"""Bounded tracked-working-tree secret checks in private, server-approved repositories.

No Git history traversal, network, execution of project code, raw findings
or secret values. This is a narrow pattern detector, not a complete scanner.
"""

import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path

from .evidence_sources import private_read
from .governance import exact, fail, identifier
from .infra_runner import InfraError, executable

RULES = {
    "aws_access_key_shape": re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "private_key_header": re.compile(
        rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
    ),
    "github_token_shape": re.compile(
        rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{30,255})\b"
    ),
    "neon_password_shape": re.compile(rb"\bnpg_[A-Za-z0-9]{12,64}\b"),
    "credential_assignment": re.compile(
        rb"(?i)\b(?:api[_-]?key|password|secret[_-]?key|access[_-]?token)\s*[:=]\s*[\"'][^\r\n\"']{16,200}[\"']"
    ),
}


def profiles(tenant, project):
    path = os.getenv("FORGE_REPOSITORY_PROFILES")
    if not path:
        return {}
    try:
        rows = json.loads(private_read(path, 65536))
    except ValueError:
        fail(503, "Repository profiles invalid")
    if not isinstance(rows, list) or len(rows) > 100:
        fail(503, "Repository profiles invalid")
    result = {}
    for row in rows:
        if not isinstance(row, dict) or (row.get("tenant"), row.get("project")) != (
            tenant,
            project,
        ):
            continue
        exact(row, {"tenant", "project", "name", "root"})
        name = identifier(row["name"])
        if name in result:
            fail(503, "Duplicate repository profile")
        result[name] = row
    return result


def scan(profile):
    root = Path(profile["root"])
    if (
        not root.is_absolute()
        or root.resolve() != root
        or not root.is_dir()
        or root.stat().st_mode & 0o077
    ):
        fail(503, "Repository root must be a private real directory")
    git_dir = root / ".git"
    if not git_dir.is_dir() or git_dir.is_symlink():
        fail(503, "Only dedicated local Git repositories supported")
    try:
        # No credentials, remote access, hooks or user shell configuration.
        command = [
            executable("git"),
            "-c",
            "core.hooksPath=/dev/null",
            "-C",
            str(root),
            "ls-files",
            "-z",
        ]
        result = subprocess.run(
            command,
            env={
                "PATH": os.defpath,
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "LANG": "C",
            },
            capture_output=True,
            timeout=10,
            check=True,
        )
        if len(result.stdout) > 262144:
            fail(409, "Repository path inventory exceeds supported limit")
        files = result.stdout.split(b"\0")[:-1]
        if len(files) > 1000 or len(files) != len(set(files)):
            fail(409, "Repository contains too many or ambiguous tracked entries")
        findings, skipped, total = [], 0, 0
        sources = hashlib.sha256()
        for raw in sorted(files):
            relative = Path(os.fsdecode(raw))
            path = root / relative
            if (
                relative.is_absolute()
                or ".." in relative.parts
                or ".git" in relative.parts
                or path.resolve() != path
            ):
                fail(409, "Unsafe tracked path")
            if not path.is_file():
                skipped += 1
                continue
            with os.fdopen(
                os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
            ) as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode):
                    fail(409, "Unsafe tracked entry")
                if info.st_size > 1024 * 1024:
                    skipped += 1
                    continue
                data = stream.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024:
                fail(409, "File changed during bounded scan")
            total += len(data)
            if total > 16 * 1024 * 1024:
                fail(409, "Repository scan exceeds byte budget")
            path_digest = hashlib.sha256(raw).hexdigest()
            sources.update(bytes.fromhex(path_digest))
            sources.update(hashlib.sha256(data).digest())
            if b"\0" in data:
                skipped += 1
                continue
            for number, line in enumerate(data.splitlines(), 1):
                for rule, pattern in RULES.items():
                    if pattern.search(line):
                        if len(findings) >= 1000:
                            fail(409, "Finding limit exceeded")
                        findings.append(
                            {
                                "file_sha256_of_path": path_digest,
                                "line": number,
                                "rule": rule,
                            }
                        )
        return {
            "findings": findings,
            "tracked_files": len(files),
            "skipped_files": skipped,
            "read_bytes": total,
            "source_sha256": sources.hexdigest(),
            "scope": "limited tracked working-tree pattern scan; no history, binary, untracked or comprehensive secret verification",
        }
    except (OSError, subprocess.SubprocessError, InfraError):
        fail(502, "Local repository scan failed")
