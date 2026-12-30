"""Real, deliberately local-only Terraform and Ansible execution."""

import hashlib
import hmac
import json
import os
import re
import sys

from .governance import canon, fail
from .infra_runner import InfraError, digest_file, state_digest, write_private

RESOURCE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")


def resources(value):
    if not isinstance(value, dict) or len(value) > 20:
        fail(422, "Provide at most 20 named local resources")
    for name, content in value.items():
        if (
            not RESOURCE.fullmatch(name)
            or not isinstance(content, str)
            or len(content.encode()) > 1024
        ):
            fail(422, "Invalid resource name or value")
    return value


def config(data):
    # Terraform JSON is a language with interpolation; escape template markers.
    result = {"terraform": {"required_version": ">= 1.4.0", "backend": {"local": {}}}}
    if data:
        result["resource"] = {
            "terraform_data": {
                k: {"input": v.replace("${", "$${").replace("%{", "%%{")}
                for k, v in data.items()
            }
        }
    return result


def module_config(inputs):
    if any(
        k
        in {
            "source",
            "version",
            "providers",
            "count",
            "for_each",
            "depends_on",
            "lifecycle",
        }
        for k in inputs
    ):
        raise InfraError("Reserved Terraform module argument")
    root = {
        "terraform": config({})["terraform"],
        "module": {
            "approved": {
                "source": "./modules/approved",
                **{
                    k: v.replace("${", "$${").replace("%{", "%%{")
                    for k, v in inputs.items()
                },
            }
        },
    }
    child = {
        "variable": {k: {"type": "string"} for k in inputs},
        "resource": {
            "terraform_data": {k: {"input": "${var." + k + "}"} for k in inputs}
        },
    }
    return root, child


def generate(cwd, params):
    if "inputs" in params:
        root, child = module_config(params["inputs"])
        target = cwd / "modules" / "approved"
        target.mkdir(parents=True, mode=0o700, exist_ok=True)
        write_private(target / "main.tf.json", canon(child).encode())
        return root
    return config(params["resources"])


def module_digest(cwd):
    child = cwd / "modules" / "approved" / "main.tf.json"
    return state_digest(child)


def safe_workspace(path):
    for item in path.rglob("*"):
        if item.is_symlink():
            raise InfraError("Symlinks are prohibited in managed workspaces")
    # The generated configuration is the only allowed Terraform configuration.
    if any(
        p.name != "main.tf.json"
        for p in path.iterdir()
        if p.name.endswith((".tf", ".tf.json"))
    ):
        raise InfraError("Unexpected Terraform configuration")


def terraform_version(runner):
    version = runner.json("terraform", ["version", "-json"]).get("terraform_version")
    if not isinstance(version, str):
        raise InfraError("Terraform version unavailable")
    return version


def tf_init(runner):
    runner.command("terraform", ["init", "-input=false", "-no-color"])
    valid = runner.json("terraform", ["validate", "-json"])
    if valid.get("valid") is not True:
        raise InfraError("Terraform validation failed")


def tf_plan(runner, job, params):
    cwd = runner.cwd
    safe_workspace(cwd)
    filename = cwd / "main.tf.json"
    write_private(filename, canon(generate(cwd, params)).encode())
    version = terraform_version(runner)
    tf_init(runner)
    name = job["id"] + ".tfplan"
    code, _ = runner.command(
        "terraform",
        [
            "plan",
            "-input=false",
            "-no-color",
            "-lock-timeout=5s",
            "-detailed-exitcode",
            "-out=" + name,
        ],
        allowed=(0, 2),
    )
    plan = runner.json("terraform", ["show", "-json", name])
    changes = []
    for change in plan.get("resource_changes", []):
        if (
            change.get("type") != "terraform_data"
            or change.get("provider_name") != "terraform.io/builtin/terraform"
        ):
            raise InfraError("Unexpected provider or resource")
        actions = change.get("change", {}).get("actions", [])
        if any(a not in {"create", "update", "delete", "no-op"} for a in actions):
            raise InfraError("Unsupported Terraform operation")
        changes.append({"address": change["address"], "actions": actions})
    return {
        "terraform_version": version,
        "changes": changes,
        "has_changes": code == 2,
        "plan_digest": digest_file(cwd / name),
        "config_digest": digest_file(filename),
        "state_digest": state_digest(cwd / "terraform.tfstate"),
        "resources": params.get("resources", params.get("inputs")),
        "module_digest": module_digest(cwd),
    }


def tf_apply(runner, source):
    cwd = runner.cwd
    result = source["result"]
    safe_workspace(cwd)
    name = source["id"] + ".tfplan"
    if (
        digest_file(cwd / name) != result["plan_digest"]
        or digest_file(cwd / "main.tf.json") != result["config_digest"]
        or module_digest(cwd) != result["module_digest"]
        or state_digest(cwd / "terraform.tfstate") != result["state_digest"]
    ):
        raise InfraError("Terraform plan, configuration or state changed after review")
    if terraform_version(runner) != result["terraform_version"]:
        raise InfraError("Terraform binary version changed")
    tf_init(runner)
    runner.command(
        "terraform", ["apply", "-input=false", "-no-color", "-lock-timeout=5s", name]
    )
    state = runner.json("terraform", ["show", "-json"])

    def collect(module):
        return module.get("resources", []) + [
            r for child in module.get("child_modules", []) for r in collect(child)
        ]

    current = collect(state.get("values", {}).get("root_module", {}))
    return {
        "state_digest": state_digest(cwd / "terraform.tfstate"),
        "resource_addresses": [r["address"] for r in current],
    }


def backup_key(secret, job):
    return hmac.new(
        secret,
        ("forge-state-backup-v1:" + job["tenant"] + ":" + job["project"]).encode(),
        hashlib.sha256,
    ).digest()


def backup_aad(job):
    return canon(
        {
            "tenant": job["tenant"],
            "project": job["project"],
            "workspace": job["workspace"],
            "id": job["id"],
        }
    ).encode()


def tf_backup(runner, job, secret):
    cwd = runner.cwd
    safe_workspace(cwd)
    if not (cwd / "terraform.tfstate").is_file():
        raise InfraError("No existing local Terraform state")
    tf_init(runner)
    raw = runner.json("terraform", ["state", "pull"])
    if raw.get("version") != 4 or not raw.get("lineage"):
        raise InfraError("Unsupported state format")
    # State consists exclusively of locally generated terraform_data values.
    if any(
        r.get("type") != "terraform_data"
        or r.get("provider") != 'provider["terraform.io/builtin/terraform"]'
        for r in raw.get("resources", [])
    ):
        raise InfraError("Only built-in local state can be backed up")
    path = cwd / (job["id"] + ".state")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(12)
    write_private(
        path,
        b"FORGE1"
        + nonce
        + AESGCM(backup_key(secret, job)).encrypt(
            nonce, canon(raw).encode(), backup_aad(job)
        ),
    )
    # Backup is an exact checksummed artifact; no remote backend credentials.
    config_file = cwd / "main.tf.json"
    cfg = json.loads(config_file.read_text())
    return {
        "backup_digest": digest_file(path),
        "serial": raw["serial"],
        "lineage": raw["lineage"],
        "config": cfg,
        "module_config": json.loads(
            (cwd / "modules" / "approved" / "main.tf.json").read_text()
        )
        if "module" in cfg
        else None,
        "state_digest": state_digest(cwd / "terraform.tfstate"),
    }


def tf_restore(runner, source, backup_dir, secret):
    cwd = runner.cwd
    safe_workspace(cwd)
    if (cwd / "terraform.tfstate").exists() or (cwd / "main.tf.json").exists():
        raise InfraError("Recovery requires a new empty workspace")
    rec = source["result"]
    artifact = backup_dir / (source["id"] + ".state")
    if digest_file(artifact) != rec["backup_digest"]:
        raise InfraError("Backup checksum mismatch")
    cfg = rec["config"]
    if cfg.get("terraform") != config({})["terraform"]:
        raise InfraError("Unsafe recovery configuration")
    if set(cfg) == {"terraform"}:
        pass
    elif set(cfg) == {"terraform", "resource"}:
        if set(cfg["resource"]) != {"terraform_data"} or any(
            not RESOURCE.fullmatch(k)
            or set(v) != {"input"}
            or not isinstance(v["input"], str)
            for k, v in cfg["resource"]["terraform_data"].items()
        ):
            raise InfraError("Unsupported recovery configuration")
    elif set(cfg) == {"terraform", "module"}:
        if (
            set(cfg["module"]) != {"approved"}
            or cfg["module"]["approved"].get("source") != "./modules/approved"
        ):
            raise InfraError("Unsupported recovery module")
        values = {k: v for k, v in cfg["module"]["approved"].items() if k != "source"}
        if any(
            not RESOURCE.fullmatch(k) or not isinstance(v, str)
            for k, v in values.items()
        ):
            raise InfraError("Invalid recovery module interface")
        _, expected = module_config(values)
        if rec.get("module_config") != expected:
            raise InfraError("Unsafe recovery module definition")
        child = cwd / "modules" / "approved"
        child.mkdir(parents=True, mode=0o700)
        write_private(child / "main.tf.json", canon(expected).encode())
    else:
        raise InfraError("Unsupported recovery configuration")
    write_private(cwd / "main.tf.json", canon(cfg).encode())
    tf_init(runner)
    local = cwd / "restore.state"
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    sealed = artifact.read_bytes()
    if not sealed.startswith(b"FORGE1") or len(sealed) < 34:
        raise InfraError("Unsupported encrypted backup")
    try:
        plaintext = AESGCM(backup_key(secret, source)).decrypt(
            sealed[6:18], sealed[18:], backup_aad(source)
        )
    except InvalidTag as exc:
        raise InfraError("Backup authentication failed") from exc
    write_private(local, plaintext)
    try:
        runner.command("terraform", ["state", "push", "-lock-timeout=5s", local.name])
    finally:
        local.unlink(missing_ok=True)
    state = runner.json("terraform", ["state", "pull"])
    if state["lineage"] != rec["lineage"] or state["serial"] < rec["serial"]:
        raise InfraError("Restored state identity not verified")
    return {
        "state_digest": state_digest(cwd / "terraform.tfstate"),
        "lineage": state["lineage"],
        "serial": state["serial"],
    }


def ansible_play(cwd, content):
    path = cwd / "managed.txt"
    if path.is_symlink():
        raise InfraError("Unsafe Ansible target")
    # Copy content is encoded as base64, preventing Jinja expressions from
    # becoming executable template input. No user-controlled module or path.
    import base64

    b64 = base64.b64encode(content.encode()).decode()
    play = [
        {
            "name": "FORGE managed configuration",
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": {"ansible_python_interpreter": sys.executable},
            "tasks": [
                {
                    "name": "Converge managed file",
                    "ansible.builtin.copy": {
                        "dest": str(path),
                        "content": "{{ '" + b64 + "' | b64decode }}",
                        "mode": "0600",
                    },
                    "no_log": True,
                }
            ],
        }
    ]
    return canon(play).encode()


def ansible_check(runner, job, params):
    import hashlib

    cwd = runner.cwd
    safe_workspace(cwd)
    write_private(
        cwd / "ansible.cfg",
        b"[defaults]\nretry_files_enabled = False\nhost_key_checking = True\nstdout_callback = default\n",
    )
    play = cwd / (job["id"] + ".play.json")
    write_private(play, ansible_play(cwd, params["content"]))
    runner.command(
        "ansible-playbook", ["-i", "localhost,", str(play), "--syntax-check"]
    )
    _, output = runner.command(
        "ansible-playbook", ["-i", "localhost,", str(play), "--check"]
    )
    # Ansible output is not retained, only observed recap and checksums.
    matches = re.findall(r"changed=(\d+)", output)
    if not matches:
        raise InfraError("Ansible recap unavailable")
    return {
        "play_digest": digest_file(play),
        "before_digest": state_digest(cwd / "managed.txt"),
        "desired_digest": hashlib.sha256(params["content"].encode()).hexdigest(),
        "changes": int(matches[-1]),
    }


def ansible_apply(runner, source):
    cwd = runner.cwd
    safe_workspace(cwd)
    rec = source["result"]
    play = cwd / (source["id"] + ".play.json")
    if (
        digest_file(play) != rec["play_digest"]
        or state_digest(cwd / "managed.txt") != rec["before_digest"]
    ):
        raise InfraError("Ansible playbook or managed file changed after review")
    runner.command("ansible-playbook", ["-i", "localhost,", str(play)])
    after = digest_file(cwd / "managed.txt")
    if after != rec["desired_digest"]:
        raise InfraError("Ansible convergence verification failed")
    return {
        "verified": True,
        "after_digest": after,
        "before_digest": rec["before_digest"],
    }


def verify_convergence(runner):
    """Re-plan without mutation; exit code 2 is an explicit unverified outcome."""
    code, _ = runner.command(
        "terraform",
        ["plan", "-input=false", "-no-color", "-lock-timeout=5s", "-detailed-exitcode"],
        allowed=(0, 2),
    )
    return {
        "converged": code == 0,
        "exit_code": code,
        "status": "configuration_matches" if code == 0 else "recovery_review_required",
        "scope": "Actual post-apply local Terraform plan; no automatic recovery.",
    }
