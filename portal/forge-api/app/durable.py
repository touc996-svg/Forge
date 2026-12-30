"""Restart-safe, approval-bound execution of bounded local policy workflows.

Each advance performs exactly one pure check in the same database transaction
as its signed receipt. No network or infrastructure mutation is dispatched.
"""

import hashlib
import hmac
import json
import uuid

from . import operations
from .governance import canon, effect, exact, fail, now, scope, validate

ACTION = "workflow.queue"


def validate_queue(params):
    exact(params, {"name", "version", "digest", "timeout_seconds"})
    operations.validate_runbook_reference(
        {k: params[k] for k in ("name", "version", "digest")}
    )
    operations.integer(params["timeout_seconds"], 1, 3600)
    return params


def sign(key, row):
    return hmac.new(
        key,
        canon({k: v for k, v in row.items() if k != "signature"}).encode(),
        hashlib.sha256,
    ).hexdigest()


def checked(key, row):
    if not hmac.compare_digest(sign(key, row), row["signature"]):
        fail(409, "Workflow integrity check failed")
    return {
        **{k: v for k, v in row.items() if k not in {"signature", "steps", "receipts"}},
        "steps": json.loads(row["steps"]),
        "receipts": json.loads(row["receipts"]),
    }


def queue(tx, actor, key, params, plan):
    validate_queue(params)
    ref = operations.get_version(
        tx, actor, key, "runbook", params["name"], params["version"]
    )
    if not hmac.compare_digest(ref["digest"], params["digest"]):
        fail(409, "Runbook digest mismatch")
    operations.validate(
        "runbook",
        {
            "name": ref["name"],
            "base_version": ref["version"] - 1,
            "data": ref["payload"],
        },
    )
    row = {
        "id": uuid.uuid4().hex,
        "tenant": actor["tenant"],
        "project": actor["project"],
        "requester": actor["id"],
        "approver": plan["approver"],
        "plan_id": plan["id"],
        "runbook_digest": ref["digest"],
        "steps": canon(ref["payload"]["steps"]),
        "receipts": "[]",
        "status": "queued",
        "deadline": now() + params["timeout_seconds"],
        "created": now(),
        "updated": now(),
    }
    row["signature"] = sign(key, row)
    tx.execute(
        "INSERT INTO workflow_runs(id,tenant,project,requester,approver,plan_id,runbook_digest,steps,receipts,status,deadline,created,updated,signature) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        tuple(row.values()),
    )
    return checked(key, row)


def list_runs(service, token):
    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        return [
            checked(service.key, row)
            for row in tx.all(
                "SELECT * FROM workflow_runs WHERE tenant=? AND project=? ORDER BY created DESC,id LIMIT 200",
                scope(actor),
            )
        ]


def advance(service, token, run_id, verb):
    if verb not in {"advance", "cancel"}:
        fail(422, "Unsupported workflow transition")
    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"}, True)
        row = tx.one(
            "SELECT * FROM workflow_runs WHERE id=? AND tenant=? AND project=?",
            (run_id, *scope(actor)),
        )
        if not row:
            fail(404, "Workflow not found")
        data = checked(service.key, row)
        if actor["id"] != row["requester"] and not (
            verb == "cancel" and actor["role"] == "admin"
        ):
            fail(403, "Workflow requester required")
        if row["status"] not in {"queued", "running"}:
            fail(409, "Workflow already terminated")
        approver = tx.one(
            "SELECT role,revoked FROM identities WHERE id=? AND tenant=? AND project=?",
            (row["approver"], *scope(actor)),
        )
        if verb == "cancel":
            row["status"] = "cancelled"
        elif now() >= row["deadline"]:
            row["status"] = "timed_out"
        elif (
            not approver
            or approver["revoked"]
            or approver["role"] not in {"admin", "approver"}
        ):
            row["status"] = "authorization_revoked"
        else:
            step = data["steps"][len(data["receipts"])]
            if step["action"] not in {"network.check", "policy.workload"}:
                fail(409, "Workflow step is not a safe local check")
            outcome = effect(
                tx,
                actor,
                {"action": step["action"]},
                validate(step["action"], step["parameters"]),
                service.key,
            )
            data["receipts"].append(
                {
                    "index": len(data["receipts"]),
                    "action": step["action"],
                    "result": outcome,
                    "at": now(),
                }
            )
            row["receipts"] = canon(data["receipts"])
            row["status"] = (
                "blocked"
                if outcome.get("allowed") is False or outcome.get("valid") is False
                else "passed"
                if len(data["receipts"]) == len(data["steps"])
                else "running"
            )
        row["updated"] = now()
        row["signature"] = sign(service.key, row)
        tx.execute(
            "UPDATE workflow_runs SET receipts=?,status=?,updated=?,signature=? WHERE id=? AND tenant=? AND project=?",
            (
                row["receipts"],
                row["status"],
                row["updated"],
                row["signature"],
                run_id,
                *scope(actor),
            ),
        )
        service.audit(
            tx, actor, "workflow." + verb, {"id": run_id, "status": row["status"]}
        )
        return checked(service.key, row)
