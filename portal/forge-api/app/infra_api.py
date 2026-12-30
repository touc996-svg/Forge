"""Authenticated infrastructure API; worker is a separate explicit process."""

import os

from fastapi import APIRouter, HTTPException, Query
from pydantic import Field

from .enterprise import Service, Strict, Token, Transition
from .infra_jobs import Jobs

router = APIRouter(prefix="/api/v1/enterprise/infra")


def jobs(service):
    root = os.getenv("FORGE_INFRA_ROOT")
    if not root:
        raise HTTPException(503, "Infrastructure worker root is not configured")
    return Jobs(service, root)


class JobRequest(Strict):
    workspace: str = Field(max_length=63)
    action: str = Field(max_length=64)
    parameters: dict


@router.get("/jobs")
def list_jobs(token: Token, service: Service):
    return jobs(service).list(token)


@router.post("/jobs", status_code=201)
def submit(body: JobRequest, token: Token, service: Service):
    return jobs(service).create(token, body.workspace, body.action, body.parameters)


@router.post("/jobs/{jid}/{verb}")
def transition(jid: str, verb: str, body: Transition, token: Token, service: Service):
    return jobs(service).transition(token, jid, verb, body.digest)


@router.get("/profiles")
def profiles(token: Token, service: Service):
    return jobs(service).available_profiles(token)


@router.get("/inventory")
def inventory(
    token: Token, service: Service, q: str = Query(default="", max_length=128)
):
    return jobs(service).inventory(token, q)


class ModuleRequest(Strict):
    name: str = Field(max_length=63)
    version: str = Field(max_length=32)
    variables: list[str] = Field(max_length=20)


@router.get("/modules")
def modules(token: Token, service: Service):
    from .infra_modules import list_modules

    return list_modules(service, token)


@router.post("/modules", status_code=201)
def add_module(body: ModuleRequest, token: Token, service: Service):
    from .infra_modules import register

    return register(
        service, token, body.name, body.version, {"variables": body.variables}
    )


@router.get("/modules/{name}/compare")
def compare_module(name: str, old: str, new: str, token: Token, service: Service):
    from .infra_modules import diff

    return diff(service, token, name, old, new)


@router.get("/backup-report/{workspace}")
def backup_report(workspace: str, token: Token, service: Service):
    from . import backup_policy

    instance = jobs(service)
    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        return backup_policy.report(instance, tx, actor, workspace)


@router.get("/remediation/{source_id}")
def remediation_preview(source_id: str, token: Token, service: Service):
    from . import remediation

    instance = jobs(service)
    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        source = instance.scoped(tx, actor, source_id)
        return remediation.review(instance, tx, source)


@router.get("/network-graph")
def network_graph(token: Token, service: Service):
    from .topology import network_graph

    return network_graph(jobs(service).inventory(token))


@router.get("/profiles/{name}/validate")
def validate_cloud_profile(name: str, token: Token, service: Service):
    from . import cloud_read
    from .governance import fail, scope
    from .infra_runner import InfraError

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        try:
            profile = cloud_read.profiles(*scope(actor)).get(name)
            if profile is None:
                fail(404, "Authorized cloud profile not found")
            cloud_read.validate_profile(profile)
        except InfraError:
            fail(422, "Provider profile configuration rejected")
        return {
            "name": name,
            "provider": profile["provider"],
            "syntax_valid": True,
            "identity_verified": False,
            "provider_called": False,
        }


@router.get("/container-profiles")
def container_profiles(token: Token, service: Service):
    from . import container_runtime
    from .governance import scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        return [
            {"name": name, "allowed_containers": len(profile["containers"])}
            for name, profile in container_runtime.profiles(*scope(actor)).items()
        ]
