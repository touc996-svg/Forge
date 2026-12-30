"""Scoped, private local Helm package inventory and immutable Git review drafts."""

import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
from pathlib import Path

from .evidence_sources import private_read
from .governance import exact, fail, identifier
from .infra_runner import executable
from .repository_scan import RULES

DIGEST = re.compile(r"[a-f0-9]{64}")
COMMIT = re.compile(r"[a-f0-9]{40}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?")


def scoped(env, tenant, project, fields):
    config = os.getenv(env)
    if not config:
        return {}
    try:
        data = json.loads(private_read(config, 65536))
    except ValueError:
        fail(503, "Invalid approved profile file")
    if not isinstance(data, list) or len(data) > 100:
        fail(503, "Invalid approved profiles")
    result = {}
    for row in data:
        if not isinstance(row, dict) or (row.get("tenant"), row.get("project")) != (
            tenant,
            project,
        ):
            continue
        exact(row, {"tenant", "project", "name", *fields})
        name = identifier(row["name"])
        if name in result:
            fail(503, "Duplicate approved profile")
        result[name] = row
    return result


def helm_profiles(tenant, project):
    return scoped("FORGE_HELM_PROFILES", tenant, project, {"packages"})


def helm_inventory(profile):
    packages = profile["packages"]
    if not isinstance(packages, list) or not 1 <= len(packages) <= 20:
        fail(503, "Provide bounded approved Helm packages")
    rows = []
    seen = set()
    for package in packages:
        exact(package, {"path", "sha256"})
        if not isinstance(package["sha256"], str) or not DIGEST.fullmatch(
            package["sha256"]
        ):
            fail(503, "Approved chart digest required")
        data = private_read(package["path"], 4 * 1024 * 1024)
        digest = hashlib.sha256(data).hexdigest()
        if digest != package["sha256"]:
            fail(409, "Chart package changed")
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                expanded, metadata = 0, None
                for count, entry in enumerate(archive, 1):
                    expanded += entry.size
                    path = Path(entry.name)
                    if (
                        count > 500
                        or expanded > 16 * 1024 * 1024
                        or path.is_absolute()
                        or ".." in path.parts
                        or not (entry.isfile() or entry.isdir())
                    ):
                        fail(409, "Unsafe or oversized chart archive")
                    if (
                        len(path.parts) == 2
                        and path.name == "Chart.yaml"
                        and entry.isfile()
                    ):
                        if metadata is not None or entry.size > 16384:
                            fail(409, "Ambiguous chart metadata")
                        metadata = archive.extractfile(entry).read().decode()
                    # No extraction or template rendering.
                if metadata is None:
                    fail(409, "Chart.yaml missing")
        except (OSError, ValueError, tarfile.TarError):
            fail(409, "Invalid chart archive")
        # Chart.yaml's top-level scalar identity fields; reject ambiguous forms.
        values = {}
        for line in metadata.splitlines():
            match = re.fullmatch(
                r"(apiVersion|name|version):\s*([A-Za-z0-9.+-]+)\s*", line
            )
            if match:
                key, value = match.groups()
                if key in values:
                    fail(409, "Duplicate chart identity")
                values[key] = value
            elif re.match(r"^(apiVersion|name|version)\s*:", line):
                fail(409, "Unsupported chart metadata scalar")
        if (
            set(values) != {"apiVersion", "name", "version"}
            or values["apiVersion"] not in {"v1", "v2"}
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,62}", values["name"])
            or not VERSION.fullmatch(values["version"])
        ):
            fail(409, "Invalid chart identity")
        identity = (values["name"], values["version"])
        if identity in seen:
            fail(409, "Duplicate chart version")
        seen.add(identity)
        rows.append(
            {
                "name": identity[0],
                "version": identity[1],
                "api_version": values["apiVersion"],
                "sha256": digest,
                "bytes": len(data),
            }
        )
    return {
        "repository": profile["name"],
        "charts": rows,
        "scope": "approved local chart packages; no remote Helm repository access or render",
    }


def git_review(profile, base, head):
    if (
        not all(isinstance(x, str) and COMMIT.fullmatch(x) for x in (base, head))
        or base == head
    ):
        fail(422, "Two distinct full Git commit IDs required")
    root = Path(profile["root"])
    if (
        not root.is_absolute()
        or root.resolve() != root
        or not root.is_dir()
        or root.stat().st_mode & 0o077
        or not (root / ".git").is_dir()
        or (root / ".git").is_symlink()
    ):
        fail(503, "Private dedicated Git repository required")
    env = {
        "PATH": os.defpath,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
        "LANG": "C",
    }

    def git(*args):
        try:
            result = subprocess.run(
                [
                    executable("git"),
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "core.fsmonitor=false",
                    "-C",
                    str(root),
                    *args,
                ],
                env=env,
                capture_output=True,
                check=True,
                timeout=8,
            )
        except (OSError, subprocess.SubprocessError):
            fail(409, "Local Git review unavailable")
        if len(result.stdout) > 2 * 1024 * 1024:
            fail(409, "Git review exceeds supported size")
        return result.stdout

    for oid in (base, head):
        if git("rev-parse", "--verify", oid + "^{commit}").decode().strip() != oid:
            fail(409, "Commit identity mismatch")
    git("merge-base", "--is-ancestor", base, head)
    patch = git(
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--binary",
        base,
        head,
        "--",
    )
    if not patch or any(rule.search(patch) for rule in RULES.values()):
        fail(409, "Empty review or possible credential in diff")
    files = git(
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--name-only",
        "-z",
        base,
        head,
        "--",
    ).split(b"\0")[:-1]
    if len(files) > 100:
        fail(409, "Too many changed paths")
    return {
        "repository": profile["name"],
        "base": base,
        "head": head,
        "changed_paths": [os.fsdecode(f) for f in files],
        "patch_sha256": hashlib.sha256(patch).hexdigest(),
        "patch_bytes": len(patch),
        "title": "Review " + head[:12],
        "scope": "local pull request draft; no remote PR created, patch remains in approved repository",
    }
