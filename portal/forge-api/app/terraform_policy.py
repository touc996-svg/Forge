"""Versioned workspace policy for FORGE's *local* Terraform plans.

Policy uses the signed, redacted plan result. The built-in provider restriction,
saved-plan digest, state digest, budget and independent approval remain mandatory.
"""

from .governance import canon, exact, fail, sha

DEFAULT = {"max_changes": 40, "max_deletes": 20, "allow_update": True}
ACTION_SEQUENCES = {
    ("no-op",),
    ("create",),
    ("update",),
    ("delete",),
    ("delete", "create"),
    ("create", "delete"),
}


def validate(data):
    exact(data, set(DEFAULT))
    for key, limit in (("max_changes", 40), ("max_deletes", 20)):
        if type(data[key]) is not int or not 0 <= data[key] <= limit:
            fail(422, "Invalid Terraform policy limit")
    if type(data["allow_update"]) is not bool:
        fail(422, "Policy update flag must be boolean")
    return data


def current(tx, actor, key, workspace):
    from . import operations

    # Workers do not authenticate using HTTP sessions; set the verified job scope.
    tx.set_scope(actor["tenant"], actor["project"])
    row = operations.latest(tx, actor, "terraform-policy", workspace)
    if row is None:
        return {"version": 0, "digest": sha(canon(DEFAULT)), "rules": DEFAULT.copy()}
    row = operations.checked(key, row)
    return {
        "version": row["version"],
        "digest": row["digest"],
        "rules": validate(row["payload"]),
    }


def evaluate(result, policy):
    rules = validate(policy["rules"])
    changes = result.get("changes")
    if not isinstance(changes, list) or len(changes) > 40:
        fail(409, "Invalid Terraform plan changes")
    seen = set()
    changed = deletes = updates = 0
    for change in changes:
        if not isinstance(change, dict) or set(change) != {"address", "actions"}:
            fail(409, "Malformed Terraform change")
        address, actions = change["address"], change["actions"]
        if (
            not isinstance(address, str)
            or not address
            or len(address) > 250
            or address in seen
            or not isinstance(actions, list)
            or any(not isinstance(a, str) for a in actions)
            or tuple(actions) not in ACTION_SEQUENCES
        ):
            fail(409, "Invalid Terraform change sequence")
        seen.add(address)
        changed += int(actions != ["no-op"])
        deletes += int("delete" in actions)
        updates += int("update" in actions)
    violations = []
    if changed > rules["max_changes"]:
        violations.append("change_limit")
    if deletes > rules["max_deletes"]:
        violations.append("delete_limit")
    if updates and not rules["allow_update"]:
        violations.append("updates_disabled")
    return {
        "policy_version": policy["version"],
        "policy_digest": policy["digest"],
        "plan_digest": result.get("plan_digest"),
        "allowed": not violations,
        "counts": {"changes": changed, "deletes": deletes, "updates": updates},
        "violations": violations,
    }


def require_current(tx, actor, key, workspace, result):
    policy = current(tx, actor, key, workspace)
    decision = evaluate(result, policy)
    reviewed = result.get("policy_decision")
    # Existing plans created before this migration must be reviewed again.
    if reviewed != decision or not decision["allowed"]:
        fail(409, "Terraform policy denied or changed; generate a fresh plan")
    return decision
