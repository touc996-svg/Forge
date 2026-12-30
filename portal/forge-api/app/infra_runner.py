"""Bounded subprocess execution and private workspace artifacts.

Only server-selected absolute executables and generated input are used.
Raw subprocess output is never stored in the API or audit.
"""

import hashlib
import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

MAX_OUTPUT = 8 * 1024 * 1024
MAX_ARTIFACT = 8 * 1024 * 1024


class InfraError(RuntimeError):
    pass


class Cancelled(InfraError):
    pass


def digest_file(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_ARTIFACT:
        raise InfraError("Missing, unsafe or oversized artifact")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def state_digest(path):
    if path.is_symlink():
        raise InfraError("Unsafe state path")
    return digest_file(path) if path.exists() else "absent"


def write_private(path, data):
    if path.is_symlink():
        raise InfraError("Unsafe artifact location")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".forge-write-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def executable(name):
    configured = os.getenv("FORGE_" + name.upper().replace("-", "_") + "_BIN")
    path = Path(configured or shutil.which(name) or "/nonexistent").resolve()
    if not path.is_file() or not os.access(path, os.X_OK):
        raise InfraError(f"{name} runtime unavailable")
    return str(path)


def kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()
    except ProcessLookupError:
        process.wait()


class Runner:
    def __init__(self, cwd, poll, lock_fd, timeout=120):
        self.cwd = Path(cwd)
        self.poll = poll
        self.lock_fd = lock_fd
        self.deadline = time.monotonic() + timeout
        self.steps = []

    def command(self, program, args, allowed=(0,), cloud=False):
        if self.poll():
            raise Cancelled("Cancellation requested")
        exe = executable(program)
        home = self.cwd / "home"
        home.mkdir(mode=0o700, exist_ok=True)
        env = {
            "PATH": os.defpath + ":" + str(Path(exe).parent),
            "HOME": str(home),
            "LANG": "C.UTF-8",
            "TF_IN_AUTOMATION": "1",
            "TF_INPUT": "0",
            "ANSIBLE_NOCOWS": "1",
            "ANSIBLE_CONFIG": str(self.cwd / "ansible.cfg"),
            "ANSIBLE_LOCAL_TEMP": str(home / "ansible-tmp"),
        }
        # Credentials are available only to explicitly opted-in read-only cloud
        # adapters, never Terraform/Ansible or user-defined commands.
        if cloud:
            for key, value in os.environ.items():
                if key in {
                    "HOME",
                    "PATH",
                    "HTTPS_PROXY",
                    "HTTP_PROXY",
                    "NO_PROXY",
                    "SSL_CERT_FILE",
                    "REQUESTS_CA_BUNDLE",
                    "CLOUDSDK_CONFIG",
                    "GOOGLE_APPLICATION_CREDENTIALS",
                    "AZURE_CONFIG_DIR",
                    "AWS_CONFIG_FILE",
                    "AWS_SHARED_CREDENTIALS_FILE",
                    "AWS_ACCESS_KEY_ID",
                    "AWS_SECRET_ACCESS_KEY",
                    "AWS_SESSION_TOKEN",
                    "AWS_WEB_IDENTITY_TOKEN_FILE",
                    "AWS_ROLE_ARN",
                    "AWS_CA_BUNDLE",
                }:
                    env[key] = value
            env.update(
                AWS_PAGER="",
                AWS_CLI_AUTO_PROMPT="off",
                CLOUDSDK_CORE_DISABLE_PROMPTS="1",
            )
        started = time.monotonic()
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            process = subprocess.Popen(
                [exe, *args],
                cwd=self.cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                start_new_session=True,
                umask=0o077,
                pass_fds=(self.lock_fd,),
            )
            try:
                while process.poll() is None:
                    if self.poll():
                        raise Cancelled("Cancellation requested")
                    if time.monotonic() > self.deadline:
                        raise InfraError("Execution deadline exceeded")
                    if (
                        os.fstat(out.fileno()).st_size + os.fstat(err.fileno()).st_size
                        > MAX_OUTPUT
                    ):
                        raise InfraError("Execution output exceeded limit")
                    time.sleep(0.15)
                if (
                    os.fstat(out.fileno()).st_size + os.fstat(err.fileno()).st_size
                    > MAX_OUTPUT
                ):
                    raise InfraError("Execution output exceeded limit")
                self.steps.append(
                    {
                        "tool": program,
                        "operation": args[0] if args else "version",
                        "exit_code": process.returncode,
                        "elapsed_ms": int((time.monotonic() - started) * 1000),
                    }
                )
                if process.returncode not in allowed:
                    raise InfraError(
                        f"{program} operation failed (exit {process.returncode})"
                    )
                out.seek(0)
                return process.returncode, out.read(MAX_OUTPUT).decode(
                    "utf-8", errors="strict"
                )
            finally:
                if process.poll() is None:
                    kill_group(process)

    def json(self, program, args, cloud=False):
        _, raw = self.command(program, args, cloud=cloud)
        try:
            return json.loads(raw)
        except (UnicodeError, ValueError) as exc:
            raise InfraError("Runtime returned invalid JSON") from exc
