"""Approval-bound planning reservations; never authorize provider expenditure."""

import hmac
import json
import re

from . import durable, operations
from .governance import canon, exact, fail, identifier, now, scope

ACTIONS = {"finance.reserve", "finance.release", "finance.reconcile"}


def estimate(quantity, unit_cents):
    operations.integer(quantity, 1, 1000000)
    operations.integer(unit_cents, 0, 100000)
    return quantity * unit_cents


def validate(action, params):
    if action == "finance.reserve":
        exact(
            params,
            {"name", "quantity", "unit_cents", "rate_source_digest", "ttl_seconds"},
        )
        identifier(params["name"])
        estimate(params["quantity"], params["unit_cents"])
        operations.integer(params["ttl_seconds"], 60, 86400)
        if not isinstance(params["rate_source_digest"], str) or not re.fullmatch(
            "[a-f0-9]{64}", params["rate_source_digest"]
        ):
            fail(422, "Declared rate source digest required")
    elif action == "finance.release":
        exact(params, {"name"})
        identifier(params["name"])
    elif action == "finance.reconcile":
        exact(params, {"name", "cost_record", "cost_digest"})
        identifier(params["name"])
        identifier(params["cost_record"])
        if not isinstance(
            params["cost_digest"], str
        ) or not operations.DIGEST.fullmatch(params["cost_digest"]):
            fail(422, "Approved billing record digest required")
    else:
        fail(422, "Unknown finance action")
    return params


def records(tx, actor, key):
    found = tx.all(
        "SELECT * FROM planning_reservations WHERE tenant=? AND project=? ORDER BY name LIMIT 10001",
        scope(actor),
    )
    if len(found) > 10000:
        fail(409, "Reservation ledger exceeds supported limit")
    for row in found:
        if not hmac.compare_digest(row["signature"], durable.sign(key, row)):
            fail(409, "Reservation ledger integrity check failed")
    return found


def committed(tx, actor, key):
    return sum(
        row["actual_cents"]
        if row["status"] == "reconciled"
        else row["estimated_cents"]
        if row["status"] == "reserved" and row["expires"] > now()
        else 0
        for row in records(tx, actor, key)
    )


def public(row):
    return {
        **{k: v for k, v in row.items() if k not in {"signature", "parameters"}},
        "parameters": json.loads(row["parameters"]),
        "effective_status": "expired"
        if row["status"] == "reserved" and row["expires"] <= now()
        else row["status"],
        "variance_cents": row["actual_cents"] - row["estimated_cents"]
        if row["actual_cents"] is not None
        else None,
        "scope": "planning ledger; no provider payment or dispatch",
    }


def effect(tx, actor, key, action, params):
    validate(action, params)
    existing = records(tx, actor, key)
    row = next((r for r in existing if r["name"] == params["name"]), None)
    if action == "finance.reserve":
        if row:
            fail(409, "Reservation name already used")
        cents = estimate(params["quantity"], params["unit_cents"])
        limit = tx.one(
            "SELECT limit_cents FROM budgets WHERE tenant=? AND project=?", scope(actor)
        )
        plans = tx.one(
            "SELECT COALESCE(SUM(cost_cents),0) AS used FROM plans WHERE tenant=? AND project=? AND (status='executed' OR (status IN ('pending','approved') AND expires>?))",
            (*scope(actor), now()),
        )["used"]
        if (
            not limit
            or plans + committed(tx, actor, key) + cents > limit["limit_cents"]
        ):
            fail(409, "Planning budget exceeded")
        row = {
            "tenant": actor["tenant"],
            "project": actor["project"],
            "name": params["name"],
            "parameters": canon(params),
            "estimated_cents": cents,
            "actual_cents": None,
            "cost_record": None,
            "status": "reserved",
            "expires": now() + params["ttl_seconds"],
        }
        row["signature"] = durable.sign(key, row)
        tx.execute(
            "INSERT INTO planning_reservations(tenant,project,name,parameters,estimated_cents,actual_cents,cost_record,status,expires,signature) VALUES(?,?,?,?,?,?,?,?,?,?)",
            tuple(row.values()),
        )
    else:
        if not row or row["status"] != "reserved":
            fail(409, "Pending reservation required")
        if action == "finance.release":
            row["status"] = "released"
        else:
            cost = operations.get_version(
                tx, actor, key, "cost", params["cost_record"], 1
            )
            if cost["digest"] != params["cost_digest"]:
                fail(409, "Reviewed billing digest mismatch")
            if any(r["cost_record"] == params["cost_record"] for r in existing):
                fail(409, "Billing record already reconciled")
            row.update(
                status="reconciled",
                cost_record=params["cost_record"],
                actual_cents=cost["payload"]["cents"],
            )
        row["signature"] = durable.sign(key, row)
        tx.execute(
            "UPDATE planning_reservations SET actual_cents=?,cost_record=?,status=?,signature=? WHERE tenant=? AND project=? AND name=?",
            (
                row["actual_cents"],
                row["cost_record"],
                row["status"],
                row["signature"],
                *scope(actor),
                row["name"],
            ),
        )
    return public(row)
