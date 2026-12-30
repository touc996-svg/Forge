"""Local secret-file provider and transactional rotation of scoped verifiers.

Raw credential bytes stay in an operator-installed private file and the
verification request. Plans, receipts and database rows retain only keyed
verifiers, never plaintext. Does not rotate third-party provider credentials.
"""

import hashlib
import hmac
import re

from . import durable
from .evidence_sources import private_read
from .governance import canon, exact, fail, identifier, now, scope
from .release_sources import scoped

ACTION = "secret.rotate"


def profiles(tenant, project):
    return scoped("FORGE_SECRET_PROFILES", tenant, project, {"path"})


def verifier(key, actor, name, data):
    return hmac.new(
        key,
        b"forge-secret-verifier-v1\0"
        + canon([*scope(actor), name]).encode()
        + b"\0"
        + data,
        hashlib.sha256,
    ).hexdigest()


def candidate(key, actor, name):
    p = profiles(*scope(actor)).get(name)
    if not p:
        fail(404, "Secret provider profile unavailable")
    data = private_read(p["path"], 4096)
    if not 32 <= len(data) <= 4096:
        fail(409, "Private credential must contain at least 32 bytes")
    return verifier(key, actor, name, data)


def read(tx, actor, key, name):
    row = tx.one(
        "SELECT * FROM managed_credentials WHERE tenant=? AND project=? AND name=?",
        (*scope(actor), name),
    )
    if row and not hmac.compare_digest(durable.sign(key, row), row["signature"]):
        fail(409, "Credential record integrity failed")
    return row


def validate(params):
    exact(params, {"name", "candidate_verifier", "base_version"})
    identifier(params["name"])
    if (
        not isinstance(params["candidate_verifier"], str)
        or not re.fullmatch(r"[a-f0-9]{64}", params["candidate_verifier"])
        or type(params["base_version"]) is not int
        or not 0 <= params["base_version"] < 10**9
    ):
        fail(422, "Reviewed credential candidate and version required")
    return params


def effect(tx, actor, key, params):
    validate(params)
    name = params["name"]
    old = read(tx, actor, key, name)
    version = old["version"] if old else 0
    if version != params["base_version"]:
        fail(409, "Stale credential version")
    new = candidate(key, actor, name)
    if not hmac.compare_digest(new, params["candidate_verifier"]):
        fail(409, "Credential candidate changed after review")
    if old and hmac.compare_digest(new, old["verifier"]):
        fail(409, "Credential has not changed")
    row = {
        "tenant": actor["tenant"],
        "project": actor["project"],
        "name": name,
        "version": version + 1,
        "verifier": new,
        "rotated": now(),
    }
    row["signature"] = durable.sign(key, row)
    if old:
        tx.execute(
            "UPDATE managed_credentials SET version=?,verifier=?,rotated=?,signature=? WHERE tenant=? AND project=? AND name=?",
            (
                row["version"],
                new,
                row["rotated"],
                row["signature"],
                *scope(actor),
                name,
            ),
        )
    else:
        tx.execute(
            "INSERT INTO managed_credentials(tenant,project,name,version,verifier,rotated,signature) VALUES(?,?,?,?,?,?,?)",
            tuple(row.values()),
        )
    return {
        "name": name,
        "version": row["version"],
        "rotated": row["rotated"],
        "scope": "FORGE-local verifier only",
    }


def check(tx, actor, key, name, value):
    row = read(tx, actor, key, name)
    if not row:
        fail(404, "Managed credential unavailable")
    if not isinstance(value, str) or not 32 <= len(value.encode()) <= 4096:
        fail(422, "Invalid credential input")
    return {
        "matches": hmac.compare_digest(
            row["verifier"], verifier(key, actor, name, value.encode())
        ),
        "version": row["version"],
    }
