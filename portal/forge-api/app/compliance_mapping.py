"""Scope-bound requirement mappings to immutable signed record references."""

from . import operations
from .governance import exact, fail, identifier

KINDS = {
    "finding",
    "observation",
    "terraform-policy",
    "backup-policy",
    "slo",
    "deployment",
    "environment",
}


def validate(data):
    exact(data, {"framework", "requirement", "references"})
    identifier(data["framework"])
    identifier(data["requirement"])
    refs = data["references"]
    if not isinstance(refs, list) or not 1 <= len(refs) <= 20:
        fail(422, "Provide 1–20 scoped evidence references")
    seen = set()
    for ref in refs:
        exact(ref, {"kind", "name", "version", "digest"})
        operations.choice(ref["kind"], KINDS)
        identifier(ref["name"])
        operations.integer(ref["version"], 1, 10**9)
        if not isinstance(ref["digest"], str) or not operations.DIGEST.fullmatch(
            ref["digest"]
        ):
            fail(422, "Evidence digest required")
        ident = (ref["kind"], ref["name"], ref["version"])
        if ident in seen:
            fail(422, "Duplicate evidence reference")
        seen.add(ident)
    return data


def check_references(tx, actor, key, data):
    result = []
    for ref in validate(data)["references"]:
        row = operations.get_version(
            tx, actor, key, ref["kind"], ref["name"], ref["version"]
        )
        if row["digest"] != ref["digest"]:
            fail(409, "Evidence reference digest does not match")
        current = operations.latest(tx, actor, ref["kind"], ref["name"])
        latest = operations.checked(key, current)
        result.append(
            {
                **ref,
                "current_version": latest["version"],
                "superseded": latest["version"] != ref["version"],
            }
        )
    return result


def report(tx, actor, key):
    mappings = []
    for row in operations.rows(tx, actor, key, "control-mapping"):
        refs = check_references(tx, actor, key, row["payload"])
        mappings.append(
            {
                "name": row["name"],
                "version": row["version"],
                "digest": row["digest"],
                "framework": row["payload"]["framework"],
                "requirement": row["payload"]["requirement"],
                "references": refs,
                "all_current": not any(r["superseded"] for r in refs),
            }
        )
    return {
        "mappings": mappings,
        "scope": "Operator-selected requirements mapped to signed scoped records; not an independent control assessment or compliance certificate.",
    }
