"""Synthetic response fixtures exercise real CLI command construction/normalization.

These are NOT live-provider acceptance or real observed resource records.
"""

import pytest
from app.cloud_read import inventory
from app.infra_runner import InfraError


class FixtureRunner:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def json(self, program, args, cloud=False):
        assert cloud
        self.calls.append((program, args))
        key = tuple(args[:2])
        return self.responses[key]


def test_aws_scope_and_normalization():
    profile = {
        "provider": "aws",
        "name": "aws-test",
        "account": "123456789012",
        "region": "us-east-1",
        "cli_profile": "test",
    }
    runner = FixtureRunner(
        {
            ("sts", "get-caller-identity"): {"Account": "123456789012"},
            ("ec2", "describe-instances"): {
                "Reservations": [
                    {
                        "Instances": [
                            {
                                "InstanceId": "i-test",
                                "VpcId": "vpc-test",
                                "State": {"Name": "running"},
                                "InstanceType": "t3.micro",
                            }
                        ]
                    }
                ]
            },
            ("ec2", "describe-vpcs"): {
                "Vpcs": [
                    {
                        "VpcId": "vpc-test",
                        "CidrBlock": "10.0.0.0/16",
                        "State": "available",
                    }
                ]
            },
            ("ec2", "describe-subnets"): {
                "Subnets": [{"SubnetId": "subnet-test", "VpcId": "vpc-test"}]
            },
            ("ec2", "describe-security-groups"): {
                "SecurityGroups": [{"GroupId": "sg-test", "VpcId": "vpc-test"}]
            },
            ("s3api", "list-buckets"): {"Buckets": [{"Name": "forge-fixture-bucket"}]},
            ("s3api", "get-bucket-location"): {"LocationConstraint": None},
            ("s3api", "get-bucket-versioning"): {"Status": "Enabled"},
        }
    )
    rows = inventory(runner, profile)["resources"]
    assert len(rows) == 5 and {r["kind"] for r in rows} == {
        "ec2",
        "vpc",
        "subnet",
        "security-group",
        "bucket",
    }
    assert next(r for r in rows if r["kind"] == "ec2")["relationships"] == ["vpc-test"]
    assert (
        next(r for r in rows if r["kind"] == "bucket")["configuration"]["versioning"]
        == "Enabled"
    )
    assert all("--profile" in a and "--region" in a for _, a in runner.calls)


def test_aws_account_mismatch_stops_before_discovery():
    p = {
        "provider": "aws",
        "name": "aws-test",
        "account": "123456789012",
        "region": "us-east-1",
        "cli_profile": "test",
    }
    r = FixtureRunner({("sts", "get-caller-identity"): {"Account": "999999999999"}})
    with pytest.raises(InfraError, match="outside"):
        inventory(r, p)
    assert len(r.calls) == 1


def test_azure_scope_and_normalization():
    sub = "12345678-1234-1234-1234-123456789012"
    tenant = "12345678-1234-1234-1234-123456789013"
    base = "/subscriptions/" + sub + "/resourceGroups/test"
    p = {
        "provider": "azure",
        "name": "az-test",
        "subscription": sub,
        "directory": tenant,
    }
    r = FixtureRunner(
        {
            ("account", "show"): {"id": sub, "tenantId": tenant},
            ("group", "list"): [{"id": base, "name": "test"}],
            ("vm", "list"): [
                {
                    "id": base + "/providers/Microsoft.Compute/virtualMachines/vm",
                    "powerState": "VM running",
                }
            ],
            ("network", "vnet"): [
                {
                    "id": base + "/providers/Microsoft.Network/virtualNetworks/vnet",
                    "subnets": [
                        {
                            "id": base
                            + "/providers/Microsoft.Network/virtualNetworks/vnet/subnets/subnet"
                        }
                    ],
                }
            ],
            ("network", "nsg"): [],
            ("storage", "account"): [
                {
                    "id": base + "/providers/Microsoft.Storage/storageAccounts/store",
                    "kind": "StorageV2",
                }
            ],
        }
    )
    rows = inventory(r, p)["resources"]
    assert len(rows) == 5
    assert next(x for x in rows if x["kind"] == "vm")["status"] == "VM running"
    assert all("--subscription" in args for _, args in r.calls)


def test_azure_foreign_resource_rejected():
    sub = "12345678-1234-1234-1234-123456789012"
    tenant = "12345678-1234-1234-1234-123456789013"
    r = FixtureRunner(
        {
            ("account", "show"): {"id": sub, "tenantId": tenant},
            ("group", "list"): [{"id": "/subscriptions/foreign/resourceGroups/test"}],
        }
    )
    with pytest.raises(InfraError, match="outside"):
        inventory(
            r,
            {
                "provider": "azure",
                "name": "az",
                "subscription": sub,
                "directory": tenant,
            },
        )


def test_gcp_scope_and_normalization():
    class GCPFixture(FixtureRunner):
        def json(self, program, args, cloud=False):
            assert cloud
            self.calls.append((program, args))
            return (
                self.responses[tuple(args[:3])]
                if args[0] == "compute"
                else self.responses[tuple(args[:2])]
            )

    p = {
        "provider": "gcp",
        "name": "gcp-test",
        "cloud_project": "forge-test",
        "account": "fixture@example.com",
    }
    r = GCPFixture(
        {
            ("projects", "describe"): {
                "projectId": "forge-test",
                "lifecycleState": "ACTIVE",
            },
            ("compute", "instances", "list"): [
                {
                    "name": "vm",
                    "selfLink": "https://www.googleapis.com/compute/v1/projects/forge-test/zones/test/instances/vm",
                    "status": "RUNNING",
                }
            ],
            ("compute", "networks", "list"): [{"name": "net"}],
            ("compute", "networks", "subnets"): [],
            ("storage", "buckets"): [{"name": "bucket", "location": "US"}],
        }
    )
    result = inventory(r, p)
    assert len(result["resources"]) == 4
    assert all("--project" in args and "--account" in args for _, args in r.calls)


def test_gcp_project_mismatch():
    p = {
        "provider": "gcp",
        "name": "gcp",
        "cloud_project": "forge-test",
        "account": "fixture@example.com",
    }
    r = FixtureRunner({("projects", "describe"): {"projectId": "foreign-project"}})
    with pytest.raises(InfraError, match="outside"):
        inventory(r, p)
