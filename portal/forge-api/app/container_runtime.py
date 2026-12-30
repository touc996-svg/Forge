"""Local Docker inspection and approval-bound lifecycle actions.

The operator installs a private allowlist of immutable container IDs. Docker
socket access is never exposed to callers; no images are pulled or built.
"""

import json
import os
import re
import stat
from pathlib import Path

from .evidence_sources import private_read
from .governance import canon, exact, fail, identifier, sha
from .infra_runner import InfraError

ID = re.compile(r"[a-f0-9]{64}$")
READ = {"container.inspect"}
MUTATIONS = {"container.start", "container.stop"}


def profiles(tenant, project):
    config = os.getenv("FORGE_CONTAINER_PROFILES")
    if not config:
        return {}
    try:
        rows = json.loads(private_read(config, 65536))
    except ValueError:
        fail(503, "Invalid container profiles")
    if not isinstance(rows, list) or len(rows) > 100:
        fail(503, "Invalid container profiles")
    result = {}
    for row in rows:
        if not isinstance(row, dict) or (row.get("tenant"), row.get("project")) != (
            tenant,
            project,
        ):
            continue
        exact(
            row,
            {"tenant", "project", "name", "socket", "containers", "zero_cost_verified"},
        )
        name = identifier(row["name"])
        ids = row["containers"]
        if (
            row["zero_cost_verified"] is not True
            or name in result
            or not isinstance(ids, list)
            or not 1 <= len(ids) <= 32
            or any(not isinstance(i, str) or not ID.fullmatch(i) for i in ids)
            or len(set(ids)) != len(ids)
            or not isinstance(row["socket"], str)
        ):
            fail(503, "Invalid container profile")
        path = Path(row["socket"])
        if not path.is_absolute() or path.resolve() != path:
            fail(503, "Docker socket must be an absolute canonical path")
        try:
            if not stat.S_ISSOCK(path.stat().st_mode):
                raise OSError()
        except OSError:
            fail(503, "Approved local Docker socket unavailable")
        result[name] = row
    return result


def resolve(tenant, project, name, digest=None):
    profile = profiles(tenant, project).get(name)
    if not profile or (digest is not None and digest != sha(canon(profile))):
        raise InfraError("Container authorization profile missing or changed")
    return profile


def args(profile, *command):
    return ["--host", "unix://" + profile["socket"], *command]


def normalize(raw, profile, cid):
    if not isinstance(raw, list) or len(raw) != 1:
        raise InfraError("Malformed container inspection")
    obj = raw[0]
    if not isinstance(obj, dict) or obj.get("Id") != cid:
        raise InfraError("Container identity mismatch")
    config, host, state = obj["Config"], obj["HostConfig"], obj["State"]
    labels = config.get("Labels") or {}
    if (
        labels.get("forge.tenant") != profile["tenant"]
        or labels.get("forge.project") != profile["project"]
    ):
        raise InfraError("Container ownership mismatch")
    user = config.get("User") or ""
    violations = []
    if not re.fullmatch(r"[1-9][0-9]*(?::[1-9][0-9]*)?", user):
        violations.append("nonroot_numeric_user_required")
    if host.get("Privileged") is not False or host.get("ReadonlyRootfs") is not True:
        violations.append("privilege_or_writable_root")
    if sorted(host.get("CapDrop") or []) != ["ALL"] or host.get("CapAdd"):
        violations.append("capabilities")
    if not any(
        s in ("no-new-privileges", "no-new-privileges:true")
        for s in host.get("SecurityOpt") or []
    ):
        violations.append("no_new_privileges_required")
    if (
        obj.get("Mounts")
        or host.get("Binds")
        or host.get("Devices")
        or host.get("DeviceRequests")
        or host.get("VolumesFrom")
        or host.get("NetworkMode") != "none"
        or host.get("PidMode") not in ("", "private")
        or host.get("IpcMode") not in ("", "private", "none")
        or host.get("PortBindings")
        or host.get("CgroupnsMode") == "host"
    ):
        violations.append("host_access_or_network")
    if any(
        "unconfined" in s or "label:disable" in s for s in host.get("SecurityOpt") or []
    ):
        violations.append("runtime_security_profile_disabled")
    # No restart policy that would allow unattended start after explicit stop.
    if (host.get("RestartPolicy") or {}).get("Name") not in ("", "no"):
        violations.append("restart_policy")
    if (
        type(host.get("Memory")) is not int
        or not 16 * 1024 * 1024 <= host["Memory"] <= 1024 * 1024 * 1024
    ):
        violations.append("memory_limit")
    if (
        type(host.get("NanoCpus")) is not int
        or not 1 <= host["NanoCpus"] <= 2_000_000_000
    ):
        violations.append("cpu_limit")
    if type(host.get("PidsLimit")) is not int or not 1 <= host["PidsLimit"] <= 256:
        violations.append("pid_limit")
    if type(state.get("Running")) is not bool:
        raise InfraError("Missing container state")
    image = obj.get("Image")
    if not isinstance(image, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", image):
        raise InfraError("Missing immutable image ID")
    return {
        "id": cid,
        "image_id": image,
        "running": state["Running"],
        "user": user,
        "memory_bytes": host.get("Memory"),
        "nano_cpus": host.get("NanoCpus"),
        "security": {"allowed": not violations, "violations": violations},
        "configuration_digest": sha(
            canon(
                {
                    "config": config,
                    "host": host,
                    "mounts": obj.get("Mounts", []),
                    "image": image,
                }
            )
        ),
    }


def read(runner, profile):
    rows = []
    for cid in profile["containers"]:
        raw = runner.json("docker", args(profile, "container", "inspect", cid))
        row = normalize(raw, profile, cid)
        row["stats"] = None
        if row["running"]:
            data = runner.json(
                "docker",
                args(
                    profile,
                    "stats",
                    "--no-stream",
                    "--no-trunc",
                    "--format",
                    "{{json .}}",
                    cid,
                ),
            )
            if not isinstance(data, dict) or data.get("ID") != cid:
                raise InfraError("Container statistics identity mismatch")
            stats = {}
            for source, key in (
                ("CPUPerc", "cpu_percent"),
                ("MemPerc", "memory_percent"),
            ):
                value = data.get(source)
                if not isinstance(value, str) or not re.fullmatch(
                    r"[0-9]{1,6}(?:\.[0-9]{1,6})?%", value
                ):
                    raise InfraError("Invalid utilization statistic")
                stats[key] = float(value[:-1])
            row["stats"] = stats
        rows.append(row)
    return {
        "profile": profile["name"],
        "profile_digest": sha(canon(profile)),
        "containers": rows,
        "scope": "allowlisted local container IDs; real Docker inspection and one-shot stats",
    }


def change(runner, profile, cid, reviewed, verb):
    if cid not in profile["containers"] or verb not in ("start", "stop"):
        raise InfraError("Container action not authorized")
    before = normalize(
        runner.json("docker", args(profile, "container", "inspect", cid)), profile, cid
    )
    if (
        before["configuration_digest"] != reviewed["configuration_digest"]
        or before["running"] != reviewed["running"]
    ):
        raise InfraError("Container configuration or state changed since review")
    if verb == "start" and not before["security"]["allowed"]:
        raise InfraError("Container runtime security policy denied start")
    target = verb == "start"
    if before["running"] == target:
        raise InfraError("Reviewed container already in requested state")
    runner.command(
        "docker",
        args(
            profile,
            "container",
            verb,
            *(["--time", "5"] if verb == "stop" else []),
            cid,
        ),
    )
    after = normalize(
        runner.json("docker", args(profile, "container", "inspect", cid)), profile, cid
    )
    if (
        after["running"] != target
        or after["configuration_digest"] != before["configuration_digest"]
    ):
        raise InfraError(
            "Container post-action verification failed; manual inspection required"
        )
    return {"id": cid, "before": before, "after": after, "verified": True}


def validate_optimization(reviewed, nano_cpus):
    """Bound a single reduction at most 25%; no cost-bearing provider change."""
    old = reviewed.get("nano_cpus")
    stats = reviewed.get("stats")
    if (
        not reviewed.get("running")
        or not reviewed["security"]["allowed"]
        or type(old) is not int
        or type(nano_cpus) is not int
        or not max(100_000_000, (old * 3 + 3) // 4) <= nano_cpus < old
        or not stats
        or stats["cpu_percent"] >= nano_cpus / 1e9 * 30
        or stats["memory_percent"] >= 40
    ):
        fail(
            409,
            "Optimization requires a secure running container, low observed utilization and bounded reduction",
        )


def optimize(runner, profile, cid, reviewed, nano_cpus):
    validate_optimization(reviewed, nano_cpus)
    if cid not in profile["containers"]:
        raise InfraError("Container outside approved profile")
    # Re-read observed utilization and exact configuration immediately before action.
    before = next(r for r in read(runner, profile)["containers"] if r["id"] == cid)
    validate_optimization(before, nano_cpus)
    if before["configuration_digest"] != reviewed["configuration_digest"]:
        raise InfraError("Container configuration changed since review")
    runner.command(
        "docker", args(profile, "update", "--cpus", f"{nano_cpus / 1e9:.9f}", cid)
    )
    after = next(r for r in read(runner, profile)["containers"] if r["id"] == cid)
    if (
        not after["running"]
        or not after["security"]["allowed"]
        or after["nano_cpus"] != nano_cpus
        or after["image_id"] != before["image_id"]
        or after["memory_bytes"] != before["memory_bytes"]
    ):
        raise InfraError(
            "Optimization verification failed; inspect container before further action"
        )
    return {
        "id": cid,
        "before": before,
        "after": after,
        "verified": True,
        "cpu_limit_delta": nano_cpus - before["nano_cpus"],
        "scope": "local CPU limit and observed one-shot utilization; no projected savings or performance guarantee",
    }
