"""Local HTTP/SQLite acceptance and explicit synthetic plan/cluster fixtures."""

import os
import subprocess
from pathlib import Path

import pytest
import test_enterprise
from app import infra_local, kube_read, terraform_policy
from app.governance import canon, now, sha
from fastapi import HTTPException
from test_enterprise import approve, budget, execute, propose, request, step, transition
from test_infra_batch02 import approve as approve_job
from test_infra_batch02 import foundation_setup, infra, lookup, run, submit

# Import fixtures into this module for pytest discovery.
assert foundation_setup and infra
setup = test_enterprise.setup
IMAGE = "forge/app@sha256:" + "a" * 64
POLICY = {"max_changes": 20, "max_deletes": 0, "allow_update": True}


def record(setup, kind, name, data, base=0):
    p = propose(
        setup, "operations." + kind, {"name": name, "base_version": base, "data": data}
    )
    approve(setup, p)
    return execute(setup, p)["result"]


def test_policy_registry_approval_revision_isolation(setup):
    budget(setup)
    p = propose(
        setup,
        "operations.terraform-policy",
        {"name": "demo", "base_version": 0, "data": POLICY},
    )
    step(setup, "operator")
    assert transition(setup, p, "execute", "operator").status_code == 409
    approve(setup, p)
    first = execute(setup, p)["result"]
    second = record(setup, "terraform-policy", "demo", {**POLICY, "max_changes": 1}, 1)
    assert second["version"] == 2 and first["digest"] != second["digest"]
    history = request(
        setup, "GET", "/operations/records/terraform-policy?history=true"
    ).json()
    assert [r["version"] for r in history] == [2, 1]
    for who in ("other", "project"):
        assert (
            request(setup, "GET", "/operations/records/terraform-policy", who).json()
            == []
        )
    p = propose(
        setup,
        "operations.terraform-policy",
        {"name": "demo", "base_version": 1, "data": POLICY},
    )
    approve(setup, p)
    assert transition(setup, p, "execute", "operator").status_code == 409


@pytest.mark.parametrize(
    "rules",
    [
        {**POLICY, "max_changes": True},
        {**POLICY, "max_changes": 41},
        {**POLICY, "max_deletes": -1},
        {**POLICY, "allow_update": "false"},
        {**POLICY, "command": "unexpected"},
    ],
)
def test_policy_rejects_malformed_rules(rules):
    with pytest.raises(HTTPException) as err:
        terraform_policy.validate(rules)
    assert err.value.status_code == 422


@pytest.mark.parametrize(
    "actions,allowed",
    [
        (["create"], True),
        (["no-op"], True),
        (["update"], False),
        (["delete"], False),
        (["delete", "create"], False),
        (["create", "delete"], False),
    ],
)
def test_policy_counts_replacements(actions, allowed):
    rules = {**POLICY, "allow_update": False}
    policy = {"version": 1, "digest": sha(canon(rules)), "rules": rules}
    result = {
        "changes": [{"address": "terraform_data.demo", "actions": actions}],
        "plan_digest": "d" * 64,
    }
    decision = terraform_policy.evaluate(result, policy)
    assert decision["allowed"] is allowed
    assert decision["counts"]["deletes"] == int("delete" in actions)


def test_policy_rejects_malformed_or_duplicate_plan():
    policy = {"version": 1, "digest": sha(canon(POLICY)), "rules": POLICY}
    for changes in (
        [{"address": "a", "actions": ["create", "update"]}],
        [{"address": "a", "actions": [{"unexpected": True}]}],
        [{"address": "a", "actions": ["create"]}] * 2,
    ):
        with pytest.raises(HTTPException):
            terraform_policy.evaluate({"changes": changes}, policy)


def test_policy_blocks_stale_approved_job_before_worker(infra, monkeypatch):
    # Synthetic Terraform result tests actual HTTP/worker authorization, not Terraform.
    setup, jobs = infra
    monkeypatch.setattr(
        infra_local,
        "tf_plan",
        lambda *a: {
            "changes": [{"address": "terraform_data.demo", "actions": ["create"]}],
            "plan_digest": "a" * 64,
        },
    )
    record(setup, "terraform-policy", "demo", POLICY)
    source = run(infra, submit(infra, "terraform.plan", {"resources": {"demo": "x"}}))
    assert source["result"]["policy_decision"]["allowed"]
    job = submit(infra, "terraform.apply", {"source_id": source["id"]})
    approve_job(infra, job)
    record(setup, "terraform-policy", "demo", {**POLICY, "max_changes": 0}, 1)
    assert jobs.run_once() is None
    assert lookup(infra, job)["status"] == "failed"
    assert (
        request(
            setup,
            "POST",
            "/infra/jobs",
            body={
                "workspace": "demo",
                "action": "terraform.apply",
                "parameters": {"source_id": source["id"]},
            },
        ).status_code
        == 409
    )


def test_policy_denied_plan_retains_decision(infra, monkeypatch):
    setup, _ = infra
    record(setup, "terraform-policy", "demo", POLICY)
    monkeypatch.setattr(
        infra_local,
        "tf_plan",
        lambda *a: {
            "changes": [{"address": "terraform_data.demo", "actions": ["delete"]}],
            "plan_digest": "a" * 64,
        },
    )
    source = run(infra, submit(infra, "terraform.plan", {"resources": {}}))
    assert source["result"]["policy_decision"]["violations"] == ["delete_limit"]
    assert (
        request(
            setup,
            "POST",
            "/infra/jobs",
            body={
                "workspace": "demo",
                "action": "terraform.apply",
                "parameters": {"source_id": source["id"]},
            },
        ).status_code
        == 409
    )


@pytest.mark.skipif(
    os.getenv("FORGE_RUN_INFRA_TESTS") != "1", reason="Real Terraform required"
)
def test_real_terraform_policy_deletion_gate(infra):
    setup, _ = infra
    record(setup, "terraform-policy", "demo", POLICY)
    source = run(infra, submit(infra, "terraform.plan", {"resources": {"demo": "x"}}))
    assert source["result"]["policy_decision"]["allowed"]
    job = submit(infra, "terraform.apply", {"source_id": source["id"]})
    approve_job(infra, job)
    run(infra, job)
    removal = run(infra, submit(infra, "terraform.plan", {"resources": {}}))
    assert removal["result"]["policy_decision"]["violations"] == ["delete_limit"]
    assert (
        request(
            setup,
            "POST",
            "/infra/jobs",
            body={
                "workspace": "demo",
                "action": "terraform.apply",
                "parameters": {"source_id": removal["id"]},
            },
        ).status_code
        == 409
    )
    assert (infra[1].root / "t1/p1/demo/terraform.tfstate").is_file()


def catalog(setup, name):
    p = propose(
        setup,
        "catalog.register",
        {
            "name": name,
            "owner": "platform",
            "repository": "https://github.com/example/" + name,
            "lifecycle": "active",
        },
    )
    approve(setup, p)
    execute(setup, p)


def environment(setup):
    budget(setup)
    catalog(setup, "demo")
    catalog(setup, "dependency")
    record(
        setup,
        "service",
        "demo",
        {
            "owner": "platform",
            "dependencies": ["dependency"],
            "documentation": "https://github.com/example/demo/docs",
            "lifecycle": "active",
        },
    )
    row = record(
        setup,
        "environment",
        "demo-staging",
        {
            "service": "demo",
            "environment": "staging",
            "image_digest": IMAGE,
            "replicas": 2,
        },
    )
    return row


def test_workspace_relationships_scope_and_missing_requirements(setup):
    row = environment(setup)
    record(
        setup,
        "slo",
        "demo-slo",
        {
            "service": "demo",
            "target_ppm": 999000,
            "window_seconds": 3600,
            "minimum_requests": 5,
        },
    )
    record(
        setup,
        "deployment",
        "demo-deployed",
        {
            "service": "demo",
            "environment": "staging",
            "deployed": now(),
            "committed": None,
            "status": "success",
            "recovered": None,
            "rework": None,
            "source_digest": "f" * 64,
        },
    )
    result = request(setup, "GET", "/operations/engineering-workspace/staging").json()
    service = next(s for s in result["services"] if s["name"] == "demo")
    assert service["repository"].endswith("/demo")
    assert service["dependencies"] == ["dependency"]
    assert service["documentation"].endswith("/docs")
    assert service["declarations"][0]["digest"] == row["digest"]
    assert service["documentation_complete"]
    assert service["last_imported_deployment"]["data"]["status"] == "success"
    dev = request(setup, "GET", "/operations/engineering-workspace/development").json()
    assert (
        "unique_environment_declaration"
        in next(s for s in dev["services"] if s["name"] == "demo")[
            "missing_requirements"
        ]
    )
    for who in ("other", "project"):
        assert (
            request(
                setup, "GET", "/operations/engineering-workspace/staging", who
            ).json()["services"]
            == []
        )
    assert (
        request(
            setup, "GET", "/operations/engineering-workspace/staging", None
        ).status_code
        == 401
    )


def test_workspace_only_current_approved_requester_actions(setup):
    budget(setup)
    plan = propose(setup)
    approve(setup, plan)
    url = "/operations/engineering-workspace/development"
    assert request(setup, "GET", url).json()["approved_actions"][0]["id"] == plan["id"]
    assert request(setup, "GET", url, "viewer").json()["approved_actions"] == []
    assert request(setup, "GET", url, "other").json()["approved_actions"] == []
    execute(setup, plan)
    assert request(setup, "GET", url).json()["approved_actions"] == []


@pytest.mark.parametrize(
    "variant,expected",
    [
        ("match", "configuration_matches"),
        ("image", "drift"),
        ("replicas", "drift"),
        ("missing", "drift"),
        ("partial", "incomplete_observation"),
    ],
)
def test_drift_http_with_synthetic_cluster_observation(
    setup, monkeypatch, variant, expected
):
    row = environment(setup)
    profile = {"name": "staging", "namespace": "staging"}
    monkeypatch.setattr(
        kube_read,
        "profiles",
        lambda tenant, project: (
            {"staging": profile} if (tenant, project) == ("t1", "p1") else {}
        ),
    )
    observed = {
        "name": "demo",
        "namespace": "staging",
        "uid": "uid",
        "observed_resource_version": "123",
        "images": [IMAGE],
        "desired_replicas": 2,
        "readyReplicas": 0,
    }
    if variant == "image":
        observed["images"] = ["mutable:latest"]
    if variant == "replicas":
        observed["desired_replicas"] = 1
    monkeypatch.setattr(
        kube_read,
        "discovery",
        lambda *a: {
            "profile": "staging",
            "namespace": "staging",
            "kind": "deployments",
            "resource_version": "123",
            "observed_at": now(),
            "more": variant == "partial",
            "items": [] if variant in {"missing", "partial"} else [observed],
        },
    )
    url = "/operations/environment-drift/demo-staging/staging"
    result = request(setup, "GET", url)
    assert result.status_code == 200, result.text
    assert result.json()["status"] == expected
    assert result.json()["desired_digest"] == row["digest"]
    assert request(setup, "GET", url, "other").status_code == 404
    assert request(setup, "GET", url, "viewer").status_code == 403


def test_release_interpreter_preflight(tmp_path):
    root = Path(__file__).resolve().parents[3]
    out = tmp_path / "candidate"
    result = subprocess.run(
        ["bash", str(root / "scripts/build_release_candidate.sh"), str(out)],
        check=False,
        env={**os.environ, "FORGE_RELEASE_PYTHON": str(tmp_path / "missing")},
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode != 0 and "Release Python unavailable" in result.stderr
    assert not out.exists()
