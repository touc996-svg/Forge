"""Protect Terraform workspace artifacts outside its bounded execution window."""

import hashlib
import hmac
import os
import re
import shutil
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .governance import canon
from .infra_runner import MAX_ARTIFACT, InfraError, write_private

MAGIC = b"FORGE-TF2"
PLAN = re.compile(r"[a-f0-9]{32}\.tfplan$")
BACKUP = re.compile(r"[a-f0-9]{32}\.state$")
FILES = {
    "terraform.tfstate",
    "terraform.tfstate.backup",
    "errored.tfstate",
    "main.tf.json",
    "modules/approved/main.tf.json",
    ".terraform.lock.hcl",
}


def key_for(secret, row):
    return hmac.new(
        secret,
        canon(
            [
                "forge-terraform-vault-v2",
                row["tenant"],
                row["project"],
                row["workspace"],
            ]
        ).encode(),
        hashlib.sha256,
    ).digest()


def seal(secret, row, relative, data):
    if len(data) > MAX_ARTIFACT:
        raise InfraError("Terraform artifact exceeds limit")
    nonce = os.urandom(12)
    return (
        MAGIC
        + nonce
        + AESGCM(key_for(secret, row)).encrypt(nonce, data, relative.encode())
    )


def unseal(secret, row, relative, data):
    if not data.startswith(MAGIC) or len(data) > MAX_ARTIFACT + 64:
        raise InfraError("Unsealed or oversized Terraform artifact")
    n = len(MAGIC)
    try:
        return AESGCM(key_for(secret, row)).decrypt(
            data[n : n + 12], data[n + 12 :], relative.encode()
        )
    except InvalidTag:
        raise InfraError(
            "Terraform artifact changed or authentication failed"
        ) from None


def artifacts(root):
    for item in root.rglob("*"):
        rel = item.relative_to(root).as_posix()
        if item.is_symlink():
            raise InfraError("Unsafe Terraform workspace artifact")
        if item.is_file() and (
            rel in FILES or PLAN.fullmatch(rel) or BACKUP.fullmatch(rel)
        ):
            if item.stat().st_mode & 0o077 or item.stat().st_size > MAX_ARTIFACT + 64:
                raise InfraError("Unsafe or oversized Terraform artifact")
            yield rel, item


class Vault:
    """Caller holds workspace lock. A persistent marker blocks blind replay.

    Plaintext is present only in the private execution directory. A crash
    leaves the marker and possibly volatile state for manual inspection.
    """

    def __init__(self, root, secret, row):
        self.root, self.secret, self.row = Path(root), secret, row
        self.marker = self.root / ".terraform-inflight"
        self.version = self.root / ".terraform-vault-v2"
        self.temp = None

    def __enter__(self):
        if self.marker.exists() or self.marker.is_symlink():
            raise InfraError(
                "Previous Terraform execution interrupted; recover workspace before retry"
            )
        ram = Path(os.getenv("FORGE_TERRAFORM_RUNTIME_DIR", "/dev/shm"))
        if not ram.is_dir() or ram.is_symlink():
            raise InfraError(
                "Configure a private RAM-backed or encrypted Terraform runtime directory"
            )
        self.temp = Path(tempfile.mkdtemp(prefix="forge-tf-", dir=ram))
        try:
            legacy = (
                not self.version.exists()
                and os.getenv("FORGE_TF_ALLOW_LEGACY_IMPORT") == "1"
            )
            # Reject unexpected Terraform config rather than silently omitting it.
            for item in self.root.iterdir():
                if item.name != "main.tf.json" and item.name.endswith(
                    (".tf", ".tf.json")
                ):
                    raise InfraError("Unexpected Terraform configuration")
            for rel, source in artifacts(self.root):
                raw = source.read_bytes()
                if not BACKUP.fullmatch(rel):
                    if raw.startswith(MAGIC):
                        raw = unseal(self.secret, self.row, rel, raw)
                    elif not legacy:
                        raise InfraError(
                            "Unsealed Terraform artifact; offline legacy import required"
                        )
                dest = self.temp / rel
                dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                write_private(dest, raw)
            # Preserve the location for recovery; do not automatically replay.
            write_private(
                self.marker,
                canon({"job": self.row["id"], "runtime": str(self.temp)}).encode(),
            )
            dfd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
            return self.temp
        except BaseException:
            shutil.rmtree(self.temp)
            raise

    def __exit__(self, typ, value, tb):
        # Terraform may have changed state even when its command failed.
        # Persist the observed state rather than restoring a stale state.
        try:
            for rel, source in artifacts(self.temp):
                raw = source.read_bytes()
                if not BACKUP.fullmatch(rel):
                    raw = seal(self.secret, self.row, rel, raw)
                dest = self.root / rel
                dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                write_private(dest, raw)
            write_private(self.version, b"2\n")
            # fsync directory entries before unmarking the transaction.
            for folder in (
                self.root,
                self.root / "modules",
                self.root / "modules/approved",
            ):
                if folder.is_dir():
                    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
            shutil.rmtree(self.temp)
            self.marker.unlink()
            fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except BaseException:  # noqa: BLE001
            # Leave marker and any surviving state for trusted operator recovery.
            raise InfraError(
                "Terraform artifact persistence incomplete; manual recovery required"
            ) from None
        return False
