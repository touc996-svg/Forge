"""Scoped engineering views and non-mutating desired/observed comparison."""

import hmac

from . import operations
from .governance import fail, now, plan_digest, scope


def workspace(tx, actor, service, environment):
    operations.choice(environment, operations.STAGES)
    catalog = tx.all(
        "SELECT name,owner,repository,lifecycle FROM catalog WHERE tenant=? AND project=? ORDER BY name LIMIT 1001",
        scope(actor),
    )
    if len(catalog) > 1000:
        fail(409, "Workspace catalog exceeds supported limit")
    metadata = {
        r["name"]: r for r in operations.rows(tx, actor, service.key, "service")
    }
    environments = operations.rows(tx, actor, service.key, "environment")
    deployments = operations.rows(tx, actor, service.key, "deployment")
    slos = operations.rows(tx, actor, service.key, "slo")
    services = []
    for item in catalog:
        name = item["name"]
        record = metadata.get(name)
        desired = [
            r
            for r in environments
            if r["payload"]["service"] == name
            and r["payload"]["environment"] == environment
        ]
        receipts = [
            r
            for r in deployments
            if r["payload"]["service"] == name
            and r["payload"]["environment"] == environment
        ]
        recent = max(
            receipts, key=lambda r: (r["payload"]["deployed"], r["name"]), default=None
        )
        missing = []
        if not record:
            missing.append("service_metadata")
        if len(desired) != 1:
            missing.append("unique_environment_declaration")
        if not any(r["payload"]["service"] == name for r in slos):
            missing.append("service_slo")
        if not recent:
            missing.append("imported_deployment_receipt")
        elif recent["payload"]["status"] != "success":
            missing.append("successful_deployment_receipt")
        if item["lifecycle"] != "active":
            missing.append("active_catalog_lifecycle")
        services.append(
            {
                **item,
                "documentation": record["payload"]["documentation"] if record else None,
                "dependencies": record["payload"]["dependencies"] if record else [],
                "declarations": [
                    {
                        "name": r["name"],
                        "version": r["version"],
                        "digest": r["digest"],
                        "data": r["payload"],
                    }
                    for r in desired
                ],
                "last_imported_deployment": {
                    "digest": recent["digest"],
                    "data": recent["payload"],
                }
                if recent
                else None,
                "missing_requirements": missing,
                "documentation_complete": not missing,
            }
        )
    # Return only independently approved, unexpired actions of this requester.
    approved = []
    if actor["role"] in {"operator", "admin"}:
        candidates = tx.all(
            "SELECT * FROM plans WHERE tenant=? AND project=? AND environment=? AND requester=? AND status='approved' ORDER BY created DESC LIMIT 101",
            (*scope(actor), environment, actor["id"]),
        )
        if len(candidates) > 100:
            fail(409, "Approved action count exceeds supported bound")
        for plan in candidates:
            if not hmac.compare_digest(plan["digest"], plan_digest(plan)):
                fail(409, "Plan integrity check failed")
            if (
                plan["expires"] <= now()
                or not plan["approval_expires"]
                or plan["approval_expires"] <= now()
                or plan["cost_cents"] != 0
                or plan["approver"] == actor["id"]
                or environment == "production"
            ):
                continue
            approver = tx.one(
                "SELECT role,revoked FROM identities WHERE tenant=? AND project=? AND id=?",
                (*scope(actor), plan["approver"]),
            )
            if (
                not approver
                or approver["revoked"]
                or approver["role"] not in {"admin", "approver"}
            ):
                continue
            if not hmac.compare_digest(
                plan["approval_signature"] or "",
                service.approval_signature(
                    plan, plan["approver"], plan["approval_expires"]
                ),
            ):
                fail(409, "Approval integrity check failed")
            if not tx.one(
                "SELECT limit_cents FROM budgets WHERE tenant=? AND project=?",
                scope(actor),
            ):
                continue
            approved.append(
                {k: plan[k] for k in ("id", "action", "digest", "approval_expires")}
            )
    return {
        "environment": environment,
        "services": services,
        "approved_actions": approved,
        "scope": "declared operational requirements and imported receipts only; no production or runtime readiness claim",
    }


def compare(desired, observation):
    """Compare a unique, approved declaration with a bounded cluster list.

    A partial list must never be mistaken for absence. A matched configuration
    does not prove workload health or network enforcement.
    """
    data = desired["payload"]
    if (
        observation.get("namespace") != data["environment"]
        or observation.get("kind") != "deployments"
    ):
        fail(409, "Observation does not match environment declaration")
    items = observation.get("items")
    if not isinstance(items, list):
        fail(502, "Malformed deployment observation")
    matches = [r for r in items if r.get("name") == data["service"]]
    if len(matches) > 1:
        fail(502, "Duplicate deployment identity")
    differences = []
    observed = matches[0] if matches else None
    if observation.get("more") or not observation.get("resource_version"):
        status = "incomplete_observation"
    elif observed is None:
        status = "drift"
        differences.append("deployment_missing")
    elif (
        observed.get("namespace") != data["environment"]
        or not observed.get("uid")
        or not observed.get("observed_resource_version")
    ):
        fail(502, "Incomplete or mismatched deployment identity")
    else:
        if observed.get("images") != [data["image_digest"]]:
            differences.append("image_digest")
        if observed.get("desired_replicas") != data["replicas"]:
            differences.append("replicas")
        status = "drift" if differences else "configuration_matches"
    return {
        "status": status,
        "differences": differences,
        "desired_digest": desired["digest"],
        "desired_version": desired["version"],
        "service": data["service"],
        "environment": data["environment"],
        "observed": observed,
        "profile": observation.get("profile"),
        "observed_at": observation.get("observed_at"),
        "resource_version": observation.get("resource_version"),
        "more": observation.get("more"),
        "scope": "image and replica declaration only; no mutation or runtime readiness claim",
    }
