"""Versioned local backup scheduling declarations and authenticated restore eligibility."""

import os
import stat
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import infra_local, operations
from .governance import exact, fail, identifier, now, scope

MAX_BACKUP_BYTES = 16 * 1024 * 1024


def validate(data):
    exact(data, {"interval_hours", "retention_hours"})
    operations.integer(data["interval_hours"], 1, 720)
    operations.integer(data["retention_hours"], data["interval_hours"], 8760)
    return data


def current(tx, actor, key, workspace):
    tx.set_scope(*scope(actor))
    row = operations.latest(tx, actor, "backup-policy", workspace)
    return operations.checked(key, row) if row else None


def inspect(root, source, result, key):
    # No directory creation, symlink traversal, or artifact path from user input.
    path = Path(root)
    for part in (*scope(source), source["workspace"]):
        identifier(part)
        path /= part
        if path.is_symlink() or not path.is_dir() or path.stat().st_mode & 0o077:
            return False
    identifier(source["id"])
    path /= source["id"] + ".state"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            st = os.fstat(handle.fileno())
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_mode & 0o077
                or st.st_size > MAX_BACKUP_BYTES
            ):
                return False
            sealed = handle.read(MAX_BACKUP_BYTES + 1)
        import hashlib

        if (
            len(sealed) > MAX_BACKUP_BYTES
            or not sealed.startswith(b"FORGE1")
            or hashlib.sha256(sealed).hexdigest() != result["backup_digest"]
        ):
            return False
        AESGCM(infra_local.backup_key(key, source)).decrypt(
            sealed[6:18], sealed[18:], infra_local.backup_aad(source)
        )
        return True
    except (OSError, InvalidTag, ValueError):
        return False


def eligible(jobs, tx, source, result, at=None):
    # created is bound into the request signature, unlike the lifecycle timestamp.
    at = now() if at is None else at
    policy = current(tx, source, jobs.g.key, source["workspace"])
    age = max(0, at - source["created"])
    expired = bool(policy and age > policy["payload"]["retention_hours"] * 3600)
    integrity = inspect(jobs.root, source, result, jobs.g.key)
    return {
        "eligible": integrity and not expired,
        "integrity_verified": integrity,
        "expired": expired,
        "age_seconds": age,
        "policy_version": policy["version"] if policy else None,
        "policy_digest": policy["digest"] if policy else None,
    }


def report(jobs, tx, actor, workspace):
    identifier(workspace)
    policy = current(tx, actor, jobs.g.key, workspace)
    rows = tx.all(
        "SELECT * FROM infra_jobs WHERE tenant=? AND project=? AND workspace=? AND action='terraform.backup' AND status='succeeded' ORDER BY created DESC,id DESC LIMIT 101",
        (*scope(actor), workspace),
    )
    if len(rows) > 100:
        fail(409, "Backup report exceeds supported history limit")
    at = now()
    entries = []
    for row in rows:
        result = jobs.result(row)
        entries.append(
            {
                "id": row["id"],
                "backup_digest": result["backup_digest"],
                **eligible(jobs, tx, row, result, at),
            }
        )
    last = next((row for row, entry in zip(rows, entries) if entry["eligible"]), None)
    due = (
        (
            last is None
            or at - last["created"] >= policy["payload"]["interval_hours"] * 3600
        )
        if policy
        else None
    )
    return {
        "workspace": workspace,
        "policy": policy,
        "backups": entries,
        "backup_due": due,
        "scope": "Local encrypted Terraform backups. Schedule is an approved declaration and due assessment, not an unattended scheduler. No automatic deletion. Restore requires separate approval.",
    }
