"""Scoped immutable registry for generated local Terraform modules."""

import json
import re

from .governance import canon, exact, fail, identifier, now, scope, sha
from .infra_local import RESOURCE

RESERVED = {
    "source",
    "version",
    "providers",
    "count",
    "for_each",
    "depends_on",
    "lifecycle",
}

VERSION = re.compile(r"^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$")


def definition(params):
    exact(params, {"variables"})
    variables = params["variables"]
    if (
        not isinstance(variables, list)
        or not 1 <= len(variables) <= 20
        or any(not isinstance(v, str) or not RESOURCE.fullmatch(v) for v in variables)
        or len(set(variables)) != len(variables)
        or any(v in RESERVED for v in variables)
    ):
        fail(422, "Module interface must contain 1–20 unique named string variables")
    return {"variables": sorted(variables)}


def get_module(tx, actor, name, version):
    identifier(name)
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        fail(422, "An exact semantic module version is required")
    row = tx.one(
        "SELECT * FROM forge_modules WHERE tenant=? AND project=? AND name=? AND version=?",
        (*scope(actor), name, version),
    )
    if not row:
        fail(404, "Module version not found")
    if sha(row["definition"]) != row["digest"]:
        fail(409, "Module definition integrity failed")
    return row


def register(service, token, name, version, body):
    identifier(name)
    if not VERSION.fullmatch(version):
        fail(422, "Exact semantic version required")
    data = canon(definition(body))
    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"admin"}, True)
        if tx.one(
            "SELECT name FROM forge_modules WHERE tenant=? AND project=? AND name=? AND version=?",
            (*scope(actor), name, version),
        ):
            fail(409, "Module version already exists")
        tx.execute(
            "INSERT INTO forge_modules VALUES(?,?,?,?,?,?,?,?)",
            (*scope(actor), name, version, data, sha(data), actor["id"], now()),
        )
        service.audit(
            tx,
            actor,
            "infra.module_registered",
            {"name": name, "version": version, "digest": sha(data)},
        )
        return view(get_module(tx, actor, name, version))


def view(row):
    return {**row, "definition": json.loads(row["definition"])}


def list_modules(service, token):
    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        return [
            view(r)
            for r in tx.all(
                "SELECT * FROM forge_modules WHERE tenant=? AND project=? ORDER BY name,version LIMIT 100",
                scope(actor),
            )
        ]


def diff(service, token, name, old, new):
    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        a = set(json.loads(get_module(tx, actor, name, old)["definition"])["variables"])
        b = set(json.loads(get_module(tx, actor, name, new)["definition"])["variables"])
        return {
            "added": sorted(b - a),
            "removed": sorted(a - b),
            "unchanged": sorted(a & b),
        }
