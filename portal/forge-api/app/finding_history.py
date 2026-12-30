"""Verified, narrowly scoped TLS finding evidence; never infers generic CVE closure."""

from . import operations
from .governance import fail, identifier


def history(tx, actor, key, name):
    identifier(name)
    revisions = [
        r
        for r in operations.rows(tx, actor, key, "finding", history=True)
        if r["name"] == name
    ]
    if not revisions:
        fail(404, "Finding not found")
    revisions.reverse()
    observations = {
        r["name"]: r for r in operations.rows(tx, actor, key, "observation")
    }
    latest = revisions[-1]
    result = {
        "name": name,
        "version": latest["version"],
        "state": latest["payload"]["state"],
        "revisions": [
            {
                "version": r["version"],
                "digest": r["digest"],
                "state": r["payload"]["state"],
                "evidence": r["payload"]["evidence"],
            }
            for r in revisions
        ],
        "verification": "not_verified",
        "verified_pair": None,
        "scope": "Only TLS availability findings with actual scoped before/after probe evidence can be verified; generic finding closure and provider vulnerability remediation are not certified.",
    }
    if (
        latest["payload"]["control"] != "tls-availability"
        or latest["payload"]["state"] != "fixed"
    ):
        return result
    # Closure must refer to a previous open version with the same immutable scope and matching failure.
    for before in reversed(revisions[:-1]):
        if before["payload"]["state"] != "open" or any(
            before["payload"][k] != latest["payload"][k]
            for k in ("owner", "control", "severity")
        ):
            continue
        for old_id in before["payload"]["evidence"]:
            old = observations.get(old_id)
            if (
                not old
                or old["payload"].get("available") is not False
                or not old["payload"].get("profile_digest")
            ):
                continue
            for new_id in latest["payload"]["evidence"]:
                new = observations.get(new_id)
                if not new:
                    continue
                prev, after = old["payload"], new["payload"]
                if (
                    after.get("available") is True
                    and after.get("verified") is True
                    and after.get("profile_digest") == prev["profile_digest"]
                    and after.get("profile") == prev["profile"]
                    and prev["observed_at"] < after["observed_at"]
                    and old["created"]
                    <= before["created"]
                    <= new["created"]
                    <= latest["created"]
                ):
                    result["verification"] = "tls_availability_recovered"
                    result["verified_pair"] = {
                        "failure": old_id,
                        "recovery": new_id,
                        "profile": after["profile"],
                        "failure_digest": old["digest"],
                        "recovery_digest": new["digest"],
                    }
                    return result
    return result
