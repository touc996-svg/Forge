"""Approved ephemeral source workspaces in scoped persistent storage.

A lease provisions an actual downloadable golden-path source archive. It does
not start a process, virtual machine, container, or arbitrary submitted code.
"""

import base64
import hashlib
import hmac
import uuid

from . import durable, operations, scaffold
from .governance import exact, fail, identifier, now, scope

ACTIONS = {"dev.lease", "dev.release", "artifact.publish"}


def validate(action, params):
    if action == "dev.lease":
        exact(params, {"name", "template", "version", "digest", "ttl_seconds"})
        identifier(params["name"])
        operations.validate_runbook_reference(
            {
                "name": params["template"],
                "version": params["version"],
                "digest": params["digest"],
            }
        )
        operations.integer(params["ttl_seconds"], 60, 86400)
    elif action == "dev.release":
        exact(params, {"id"})
        identifier(params["id"])
    elif action == "artifact.publish":
        exact(params, {"id", "name", "version", "digest"})
        identifier(params["id"])
        identifier(params["name"])
        identifier(params["version"])
        if not isinstance(params["digest"], str) or not operations.DIGEST.fullmatch(
            params["digest"]
        ):
            fail(422, "Reviewed artifact digest required")
    else:
        fail(422, "Unknown workspace action")
    return params


def verify(key, row):
    if not hmac.compare_digest(durable.sign(key, row), row["signature"]):
        fail(409, "Workspace record integrity failed")
    return row


def public(row):
    return {k: v for k, v in row.items() if k not in {"archive", "signature"}}


def get(tx, actor, key, lease_id):
    row = tx.one(
        "SELECT * FROM dev_leases WHERE tenant=? AND project=? AND id=?",
        (*scope(actor), lease_id),
    )
    if not row:
        fail(404, "Development lease not found")
    return verify(key, row)


def sweep(tx, actor, key):
    rows = tx.all(
        "SELECT * FROM dev_leases WHERE tenant=? AND project=? AND status='active' AND expires<=? LIMIT 200",
        (*scope(actor), now()),
    )
    for row in rows:
        verify(key, row)
        row.update(status="expired", archive=None)
        row["signature"] = durable.sign(key, row)
        tx.execute(
            "UPDATE dev_leases SET status=?,archive=NULL,signature=? WHERE tenant=? AND project=? AND id=?",
            (row["status"], row["signature"], *scope(actor), row["id"]),
        )
    return len(rows)


def source_bytes(row):
    if row["status"] != "active" or row["expires"] <= now() or not row["archive"]:
        fail(410, "Development lease expired or released")
    return archive_bytes(row)


def archive_bytes(row):
    try:
        data = base64.b64decode(row["archive"], validate=True)
    except ValueError:
        fail(409, "Workspace content invalid")
    if hashlib.sha256(data).hexdigest() != row["digest"]:
        fail(409, "Workspace content digest mismatch")
    return data


def effect(tx, actor, key, action, params, plan):
    validate(action, params)
    sweep(tx, actor, key)
    if action == "dev.lease":
        if plan["environment"] != "development":
            fail(403, "Development leases require development environment")
        ref = operations.get_version(
            tx, actor, key, "template", params["template"], params["version"]
        )
        if ref["digest"] != params["digest"] or ref["payload"] != {
            "template": "python-api",
            "revision": 1,
        }:
            fail(409, "Approved template revision mismatch")
        if tx.one(
            "SELECT id FROM dev_leases WHERE tenant=? AND project=? AND name=? AND status='active'",
            (*scope(actor), params["name"]),
        ):
            fail(409, "Active workspace name already used")
        count = tx.one(
            "SELECT COUNT(*) AS n FROM dev_leases WHERE tenant=? AND project=? AND status='active'",
            scope(actor),
        )["n"]
        if count >= 32:
            fail(409, "Workspace lease limit reached")
        data = scaffold.python_api(params["name"])
        row = {
            "id": uuid.uuid4().hex,
            "tenant": actor["tenant"],
            "project": actor["project"],
            "name": params["name"],
            "template_digest": ref["digest"],
            "digest": hashlib.sha256(data).hexdigest(),
            "archive": base64.b64encode(data).decode(),
            "created": now(),
            "expires": now() + params["ttl_seconds"],
            "status": "active",
            "requester": actor["id"],
        }
        row["signature"] = durable.sign(key, row)
        tx.execute(
            "INSERT INTO dev_leases(id,tenant,project,name,template_digest,digest,archive,created,expires,status,requester,signature) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            tuple(row.values()),
        )
        return public(row)
    row = get(tx, actor, key, params["id"])
    if action == "dev.release":
        if row["status"] != "active":
            fail(409, "Active lease required")
        row.update(status="released", archive=None)
        row["signature"] = durable.sign(key, row)
        tx.execute(
            "UPDATE dev_leases SET status=?,archive=NULL,signature=? WHERE tenant=? AND project=? AND id=?",
            (row["status"], row["signature"], *scope(actor), row["id"]),
        )
        return public(row)
    data = source_bytes(row)
    if params["digest"] != row["digest"]:
        fail(409, "Artifact review mismatch")
    if tx.one(
        "SELECT name FROM local_artifacts WHERE tenant=? AND project=? AND name=? AND version=?",
        (*scope(actor), params["name"], params["version"]),
    ):
        fail(409, "Artifact version is immutable")
    artifact = {
        "tenant": actor["tenant"],
        "project": actor["project"],
        "name": params["name"],
        "version": params["version"],
        "digest": row["digest"],
        "archive": base64.b64encode(data).decode(),
        "source_id": row["id"],
        "created": now(),
    }
    artifact["signature"] = durable.sign(key, artifact)
    tx.execute(
        "INSERT INTO local_artifacts(tenant,project,name,version,digest,archive,source_id,created,signature) VALUES(?,?,?,?,?,?,?,?,?)",
        tuple(artifact.values()),
    )
    return public(artifact)


def artifact_data(tx, actor, key, name, version):
    row = tx.one(
        "SELECT * FROM local_artifacts WHERE tenant=? AND project=? AND name=? AND version=?",
        (*scope(actor), name, version),
    )
    if not row:
        fail(404, "Local artifact version not found")
    verify(key, row)
    return archive_bytes(row)
