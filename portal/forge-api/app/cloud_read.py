"""Approved scope, fixed CLI read operations, normalized inventory.

No cloud discovery is enabled by default. No create/update/delete commands.
"""

import json
import os
import re
import uuid
from pathlib import Path

from .governance import identifier
from .infra_runner import InfraError

PROVIDERS = {"aws", "azure", "gcp"}
AZ_ID = re.compile(
    r"^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$"
)
AWS_ACCOUNT = re.compile(r"^[0-9]{12}$")
GCP_PROJECT = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
SAFE_NAME = re.compile(r"^[A-Za-z0-9_.@:/-]{1,512}$")


def profiles(tenant, project):
    path = os.getenv("FORGE_CLOUD_PROFILES")
    if not path:
        return {}
    p = Path(path)
    if (
        p.is_symlink()
        or not p.is_file()
        or p.stat().st_mode & 0o077
        or p.stat().st_size > 65536
    ):
        raise InfraError("Cloud profile file must be private and bounded")
    data = json.loads(p.read_text())
    result = {}
    for profile in data:
        if profile.get("tenant") != tenant or profile.get("project") != project:
            continue
        name = identifier(profile.get("name"))
        if name in result or profile.get("provider") not in PROVIDERS:
            raise InfraError("Invalid or duplicate cloud profile")
        if profile.get("read_cost_verified_zero") is not True:
            continue
        result[name] = profile
    return result


def validate_profile(p):
    if not isinstance(p, dict):
        raise InfraError("Invalid cloud profile")
    provider = p.get("provider")

    def field(name):
        value = p.get(name)
        if not isinstance(value, str) or len(value) > 256:
            raise InfraError("Missing or invalid provider scope field")
        return value

    if provider == "aws":
        if not AWS_ACCOUNT.fullmatch(field("account")) or not re.fullmatch(
            r"[a-z]{2}(?:-[a-z]+)+-[0-9]", field("region")
        ):
            raise InfraError("Invalid AWS account/region scope")
        identifier(field("cli_profile"))
    elif provider == "azure":
        if not AZ_ID.fullmatch(field("subscription")) or not AZ_ID.fullmatch(
            field("directory")
        ):
            raise InfraError("Invalid Azure subscription/directory scope")
        if any(uuid.UUID(field(k)).int == 0 for k in ("subscription", "directory")):
            raise InfraError("Azure scope cannot be a nil UUID")
    elif provider == "gcp":
        if not GCP_PROJECT.fullmatch(field("cloud_project")) or not re.fullmatch(
            r"[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+", field("account")
        ):
            raise InfraError("Invalid GCP project/account scope")
    else:
        raise InfraError("Unknown cloud provider")


def inventory(runner, p):
    validate_profile(p)
    provider = p["provider"]
    rows = []

    def add(
        kind,
        rid,
        name=None,
        location=None,
        status=None,
        relationships=None,
        owner=None,
        configuration=None,
    ):
        if not isinstance(rid, str) or not SAFE_NAME.fullmatch(rid):
            raise InfraError("Invalid provider resource identity")

        def clean(v):
            return (
                v
                if isinstance(v, str)
                and len(v) <= 256
                and not any(ord(c) < 32 for c in v)
                else None
            )

        if len(rows) >= 1000:
            raise InfraError("Inventory exceeds bounded snapshot size")
        rows.append(
            {
                "provider": provider,
                "kind": kind,
                "id": rid,
                "name": clean(name),
                "location": clean(location),
                "status": clean(status),
                "relationships": [
                    x
                    for x in (relationships or [])
                    if isinstance(x, str) and SAFE_NAME.fullmatch(x)
                ],
                "owner": clean(owner),
                "configuration": {
                    k: clean(v) for k, v in (configuration or {}).items()
                },
            }
        )

    if provider == "aws":

        def call(service, *args):
            return runner.json(
                "aws",
                [
                    service,
                    *args,
                    "--profile",
                    p["cli_profile"],
                    "--region",
                    p["region"],
                    "--output",
                    "json",
                    "--no-cli-pager",
                ],
                cloud=True,
            )

        if call("sts", "get-caller-identity").get("Account") != p["account"]:
            raise InfraError("AWS identity account outside approved scope")
        for reservation in call("ec2", "describe-instances")["Reservations"]:
            for item in reservation["Instances"]:
                tags = {t["Key"]: t["Value"] for t in item.get("Tags", [])}
                add(
                    "ec2",
                    item["InstanceId"],
                    tags.get("Name"),
                    p["region"],
                    item.get("State", {}).get("Name"),
                    [item.get("VpcId"), item.get("SubnetId")]
                    + [g.get("GroupId") for g in item.get("SecurityGroups", [])],
                    tags.get("owner"),
                    {"instance_type": item.get("InstanceType")},
                )
        for kind, command, key, idkey in [
            ("vpc", "describe-vpcs", "Vpcs", "VpcId"),
            ("subnet", "describe-subnets", "Subnets", "SubnetId"),
            ("security-group", "describe-security-groups", "SecurityGroups", "GroupId"),
        ]:
            for item in call("ec2", command)[key]:
                tags = {t["Key"]: t["Value"] for t in item.get("Tags", [])}
                add(
                    kind,
                    item[idkey],
                    tags.get("Name") or item.get("GroupName"),
                    p["region"],
                    item.get("State"),
                    [item.get("VpcId")] if kind != "vpc" else [],
                    tags.get("owner"),
                    {"cidr": item.get("CidrBlock")},
                )
        for bucket in call("s3api", "list-buckets")["Buckets"]:
            name = bucket["Name"]
            if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", name):
                raise InfraError("Invalid S3 bucket identity")
            region = (
                call(
                    "s3api",
                    "get-bucket-location",
                    "--bucket",
                    name,
                    "--expected-bucket-owner",
                    p["account"],
                ).get("LocationConstraint")
                or "us-east-1"
            )
            versioning = call(
                "s3api",
                "get-bucket-versioning",
                "--bucket",
                name,
                "--expected-bucket-owner",
                p["account"],
            ).get("Status", "Disabled")
            add("bucket", name, name, region, configuration={"versioning": versioning})
    elif provider == "azure":

        def call(*args):
            return runner.json(
                "az",
                [
                    *args,
                    "--subscription",
                    p["subscription"],
                    "--output",
                    "json",
                    "--only-show-errors",
                ],
                cloud=True,
            )

        account = call("account", "show")
        if (
            account.get("id") != p["subscription"]
            or account.get("tenantId") != p["directory"]
        ):
            raise InfraError("Azure identity outside approved subscription/directory")
        prefix = "/subscriptions/" + p["subscription"].lower() + "/"
        for kind, args in [
            ("resource-group", ["group", "list"]),
            ("vm", ["vm", "list", "--show-details"]),
            ("vnet", ["network", "vnet", "list"]),
            ("security-group", ["network", "nsg", "list"]),
            ("storage", ["storage", "account", "list"]),
        ]:
            for item in call(*args):
                if not item["id"].lower().startswith(prefix):
                    raise InfraError("Azure resource outside configured subscription")
                links = []
                links.extend(
                    x.get("id")
                    for x in item.get("networkProfile", {}).get("networkInterfaces", [])
                )
                add(
                    kind,
                    item["id"],
                    item.get("name"),
                    item.get("location"),
                    item.get("powerState") or item.get("provisioningState"),
                    links,
                    (item.get("tags") or {}).get("owner"),
                    {
                        "vm_size": (item.get("hardwareProfile") or {}).get("vmSize"),
                        "storage_kind": item.get("kind"),
                    },
                )
                if kind == "vnet":
                    for subnet in item.get("subnets", []):
                        if not subnet["id"].lower().startswith(prefix):
                            raise InfraError(
                                "Azure subnet outside configured subscription"
                            )
                        add(
                            "subnet",
                            subnet["id"],
                            subnet.get("name"),
                            item.get("location"),
                            subnet.get("provisioningState"),
                            [item["id"]],
                            configuration={"cidr": subnet.get("addressPrefix")},
                        )
    else:

        def call(*args):
            return runner.json(
                "gcloud",
                [
                    *args,
                    "--project",
                    p["cloud_project"],
                    "--account",
                    p["account"],
                    "--format=json",
                    "--quiet",
                ],
                cloud=True,
            )

        project = call("projects", "describe", p["cloud_project"])
        if project.get("projectId") != p["cloud_project"]:
            raise InfraError("GCP project outside approved scope")
        add(
            "project",
            project["projectId"],
            project.get("name"),
            status=project.get("lifecycleState"),
        )
        for kind, args in [
            ("instance", ["compute", "instances", "list"]),
            ("network", ["compute", "networks", "list"]),
            ("subnet", ["compute", "networks", "subnets", "list"]),
            ("bucket", ["storage", "buckets", "list"]),
        ]:
            for item in call(*args):
                rid = item.get("selfLink") or item.get("name")
                links = (
                    [i.get("network") for i in item.get("networkInterfaces", [])]
                    + [i.get("subnetwork") for i in item.get("networkInterfaces", [])]
                    + [item.get("network")]
                )
                add(
                    kind,
                    rid,
                    item.get("name"),
                    item.get("zone") or item.get("region") or item.get("location"),
                    item.get("status"),
                    links,
                    (item.get("labels") or {}).get("owner"),
                    {
                        "machine_type": item.get("machineType"),
                        "cidr": item.get("ipCidrRange"),
                    },
                )
    keys = {(r["kind"], r["id"]) for r in rows}
    if len(keys) != len(rows):
        raise InfraError("Duplicate provider resource identities")
    return {
        "provider": provider,
        "profile": p["name"],
        "resources": sorted(rows, key=lambda r: (r["kind"], r["id"])),
        "complete": True,
    }


def compare(old, new):
    def index(rows):
        return {(r["provider"], r["kind"], r["id"]): r for r in rows}

    before, after = index(old), index(new)
    return {
        "added": [after[k] for k in sorted(after.keys() - before.keys())],
        "removed": [before[k] for k in sorted(before.keys() - after.keys())],
        "changed": [
            {"before": before[k], "after": after[k]}
            for k in sorted(before.keys() & after.keys())
            if before[k] != after[k]
        ],
    }
