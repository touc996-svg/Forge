"""Approval-bound provider mutations; operator-installed, expiring zero-cost profiles.

No public endpoint, token, workflow inputs, runner, repo, or target can be chosen
by a job submitter. Workers never retry a POST after an ambiguous response.
"""

import base64
import http.client
import json
import os
import re
import ssl
from urllib.parse import quote

from .governance import canon, fail, identifier, now, sha
from .infra_runner import InfraError
from .release_sources import scoped

MUTATIONS = {"github.dispatch", "github.cancel", "azure.run", "argo.sync"}
HEX = re.compile(r"[a-f0-9]{40}")
ID = re.compile(r"[1-9][0-9]{0,17}")


def profiles(tenant, project):
    return scoped(
        "FORGE_PROVIDER_ACTION_PROFILES",
        tenant,
        project,
        {
            "action",
            "target",
            "credential_env",
            "zero_cost_verified",
            "expires",
            "cost_evidence_digest",
        },
    )


def validate(profile):
    action, target = profile["action"], profile["target"]
    if action not in MUTATIONS or not isinstance(target, dict):
        fail(422, "Unsupported provider action")
    if (
        profile["zero_cost_verified"] is not True
        or type(profile["expires"]) is not int
        or not now() < profile["expires"] <= now() + 86400
        or not re.fullmatch(r"[a-f0-9]{64}", str(profile["cost_evidence_digest"]))
        or not re.fullmatch(
            r"FORGE_PROVIDER_SECRET_[A-Z0-9_]{1,64}", str(profile["credential_env"])
        )
    ):
        fail(403, "Current explicit zero-cost authorization required")
    fields = {
        "github.dispatch": {"org", "repo", "workflow_id", "tag", "commit"},
        "github.cancel": {"org", "repo", "workflow_id", "run_id", "commit"},
        "azure.run": {"org", "project", "pipeline_id", "commit", "ref"},
        "argo.sync": {
            "host",
            "port",
            "ca_file",
            "application",
            "project",
            "repo_url",
            "commit",
            "spec_digest",
        },
    }[action]
    if set(target) != fields:
        fail(422, "Invalid action target")
    for field in fields & {"org", "repo", "project", "application"}:
        identifier(target[field])
    for field in fields & {"workflow_id", "pipeline_id", "run_id"}:
        if type(target[field]) is not int or not ID.fullmatch(str(target[field])):
            fail(422, "Invalid target identifier")
    if not isinstance(target["commit"], str) or not HEX.fullmatch(target["commit"]):
        fail(422, "Pinned commit required")
    if action == "github.dispatch" and not re.fullmatch(
        r"[A-Za-z0-9_.-]{1,100}", str(target["tag"])
    ):
        fail(422, "Pinned release tag required")
    if action == "azure.run" and not re.fullmatch(
        r"refs/heads/[A-Za-z0-9_./-]{1,100}", str(target["ref"])
    ):
        fail(422, "Approved pipeline ref required")
    if action == "argo.sync":
        from pathlib import Path

        if (
            not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", str(target["host"]))
            or type(target["port"]) is not int
            or not 1 <= target["port"] <= 65535
            or not isinstance(target["ca_file"], str)
            or not Path(target["ca_file"]).is_absolute()
            or not Path(target["ca_file"]).is_file()
            or Path(target["ca_file"]).is_symlink()
            or not re.fullmatch(
                r"https://[A-Za-z0-9.-]+/[A-Za-z0-9_./-]{1,220}",
                str(target["repo_url"]),
            )
            or not re.fullmatch(r"[a-f0-9]{64}", str(target["spec_digest"]))
        ):
            fail(422, "Invalid Argo TLS/scope target")
    return profile


def resolve(row, name, digest=None):
    p = profiles(row["tenant"], row["project"]).get(name)
    if not p and digest is None:
        fail(403, "No approved scoped provider profile")
    if not p or (digest and sha(canon(p)) != digest):
        raise InfraError("Provider authorization missing or changed")
    return validate(p)


def request(profile, method, path, payload=None):
    """Fixed endpoint TLS, bounded response, no redirects or retries."""
    token = os.getenv(profile["credential_env"])
    if not token or len(token) > 8192 or "\r" in token or "\n" in token:
        raise InfraError("Provider credential unavailable")
    action, target = profile["action"], profile["target"]
    headers = {"Accept": "application/json", "User-Agent": "FORGE-governed-worker"}
    if action.startswith("github."):
        host, port = "api.github.com", 443
        headers.update(
            {"Authorization": "Bearer " + token, "X-GitHub-Api-Version": "2022-11-28"}
        )
        context = ssl.create_default_context()
    elif action == "azure.run":
        host, port = "dev.azure.com", 443
        headers["Authorization"] = (
            "Basic " + base64.b64encode((":" + token).encode()).decode()
        )
        context = ssl.create_default_context()
    else:
        host, port = target["host"], target["port"]
        headers["Authorization"] = "Bearer " + token
        context = ssl.create_default_context(cafile=target["ca_file"])
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if payload is not None:
        headers["Content-Type"] = "application/json"
    connection = http.client.HTTPSConnection(host, port, context=context, timeout=8)
    try:
        connection.request(
            method,
            path,
            body=canon(payload).encode() if payload is not None else None,
            headers=headers,
        )
        response = connection.getresponse()
        raw = response.read(2 * 1024 * 1024 + 1)
        if response.status not in (200, 201, 202, 204) or len(raw) > 2 * 1024 * 1024:
            raise InfraError(
                "Provider denied operation or response exceeded limit; inspect provider before retry"
            )
        return json.loads(raw) if raw else {}
    except (OSError, ValueError, http.client.HTTPException):
        raise InfraError(
            "Provider response uncertain; inspect provider before submitting a new review"
        ) from None
    finally:
        connection.close()


def paths(p):
    t = p["target"]
    if p["action"].startswith("github."):
        return "/repos/" + quote(t["org"], safe="") + "/" + quote(t["repo"], safe="")
    if p["action"] == "azure.run":
        return (
            "/"
            + quote(t["org"], safe="")
            + "/"
            + quote(t["project"], safe="")
            + "/_apis/pipelines/"
            + str(t["pipeline_id"])
        )
    return "/api/v1/applications/" + quote(t["application"], safe="")


def observe(p):
    a, t, path = p["action"], p["target"], paths(p)
    if a == "github.dispatch":
        w = request(p, "GET", path + "/actions/workflows/" + str(t["workflow_id"]))
        ref = request(
            p, "GET", path + "/commits/" + quote("refs/tags/" + t["tag"], safe="")
        )
        if (
            w.get("id") != t["workflow_id"]
            or w.get("state") != "active"
            or ref.get("sha") != t["commit"]
        ):
            raise InfraError("Approved workflow or pinned tag changed")
        return {"workflow_id": w["id"], "commit": ref["sha"], "tag": t["tag"]}
    if a == "github.cancel":
        run = request(p, "GET", path + "/actions/runs/" + str(t["run_id"]))
        if (
            run.get("id") != t["run_id"]
            or run.get("workflow_id") != t["workflow_id"]
            or run.get("head_sha") != t["commit"]
            or run.get("status")
            not in {"queued", "in_progress", "waiting", "pending", "requested"}
        ):
            raise InfraError("Run not in approved scope or no longer cancellable")
        return {
            "run_id": run["id"],
            "workflow_id": run["workflow_id"],
            "commit": run["head_sha"],
            "status": run["status"],
        }
    if a == "azure.run":
        pipeline = request(p, "GET", path + "?api-version=7.1")
        if (
            pipeline.get("id") != t["pipeline_id"]
            or type(pipeline.get("revision")) is not int
        ):
            raise InfraError("Pipeline identity or revision not verified")
        return {
            "pipeline_id": pipeline["id"],
            "revision": pipeline["revision"],
            "commit": t["commit"],
            "ref": t["ref"],
        }
    data = request(p, "GET", path + "?project=" + quote(t["project"], safe=""))
    spec = data.get("spec", {})
    if (
        data.get("metadata", {}).get("name") != t["application"]
        or spec.get("project") != t["project"]
        or spec.get("sources")
        or spec.get("source", {}).get("repoURL") != t["repo_url"]
        or sha(canon(spec)) != t["spec_digest"]
        or data.get("operation")
    ):
        raise InfraError("Argo application spec, source or operation changed")
    return {
        "application": t["application"],
        "spec_digest": t["spec_digest"],
        "commit": t["commit"],
        "project": t["project"],
    }


def review(p):
    return {
        "profile": p["name"],
        "profile_digest": sha(canon(p)),
        "action": p["action"],
        "target": observe(p),
        "cost_cents": 0,
        "cost_evidence_digest": p["cost_evidence_digest"],
    }


def execute(p, reviewed, poll):
    if review(p) != reviewed or poll():
        raise InfraError("Provider review is stale or authorization withdrawn")
    a, t, path = p["action"], p["target"], paths(p)
    if a == "github.dispatch":
        response = request(
            p,
            "POST",
            path + "/actions/workflows/" + str(t["workflow_id"]) + "/dispatches",
            {"ref": t["tag"]},
        )
        # Older API returns 204 without a run ID. Never invent correlation.
        rid = response.get("workflow_run_id") or response.get("id")
        observed = None
        if type(rid) is int and rid > 0:
            run = request(p, "GET", path + "/actions/runs/" + str(rid))
            if (
                run.get("id") == rid
                and run.get("workflow_id") == t["workflow_id"]
                and run.get("head_sha") == t["commit"]
            ):
                observed = {"run_id": rid, "status": run.get("status")}
        return {
            "request_accepted": True,
            "observed_run": observed,
            "verified": observed is not None,
        }
    if a == "github.cancel":
        request(p, "POST", path + "/actions/runs/" + str(t["run_id"]) + "/cancel")
        remote = request(p, "GET", path + "/actions/runs/" + str(t["run_id"]))
        return {
            "request_accepted": True,
            "run_id": t["run_id"],
            "status": remote.get("status"),
            "conclusion": remote.get("conclusion"),
            "verified": remote.get("id") == t["run_id"]
            and remote.get("conclusion") == "cancelled",
        }
    if a == "azure.run":
        response = request(
            p,
            "POST",
            path
            + "/runs?api-version=7.1&pipelineVersion="
            + str(reviewed["target"]["revision"]),
            {
                "resources": {
                    "repositories": {
                        "self": {"refName": t["ref"], "version": t["commit"]}
                    }
                },
            },
        )
        rid = response.get("id")
        if type(rid) is not int or rid < 1:
            raise InfraError(
                "Pipeline request possibly accepted but run ID unavailable"
            )
        remote = request(p, "GET", path + "/runs/" + str(rid) + "?api-version=7.1")
        repo = remote.get("resources", {}).get("repositories", {}).get("self", {})
        return {
            "request_accepted": True,
            "run_id": rid,
            "state": remote.get("state"),
            "verified": remote.get("id") == rid and repo.get("version") == t["commit"],
        }
    request(
        p,
        "POST",
        path + "/sync",
        {
            "revision": t["commit"],
            "prune": False,
            "dryRun": False,
            "project": t["project"],
            "syncStrategy": {"apply": {"force": False}},
        },
    )
    remote = request(p, "GET", path + "?project=" + quote(t["project"], safe=""))
    status = remote.get("status", {})
    sync = status.get("sync", {})
    operation = status.get("operationState", {})
    return {
        "request_accepted": True,
        "phase": operation.get("phase"),
        "sync": sync.get("status"),
        "revision": sync.get("revision"),
        "verified": operation.get("phase") == "Succeeded"
        and sync.get("status") == "Synced"
        and sync.get("revision") == t["commit"],
    }
