"""Authenticated operational records and scoped reporting."""

from fastapi import APIRouter

from . import operations
from .enterprise import Service, Token

router = APIRouter(prefix="/api/v1/enterprise/operations")


@router.get("/records/{kind}")
def records(kind: str, token: Token, service: Service, history: bool = False):
    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        return operations.rows(tx, actor, service.key, kind, history)


@router.get("/cost-report")
def costs(token: Token, service: Service):
    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        return operations.cost_report(operations.rows(tx, actor, service.key, "cost"))


@router.get("/scaffold/{name}/{version}/{service_name}")
def scaffold(
    name: str, version: int, service_name: str, token: Token, service: Service
):
    from fastapi.responses import Response

    from .governance import fail, identifier, scope
    from .scaffold import python_api

    identifier(service_name)
    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        record = operations.get_version(
            tx, actor, service.key, "template", name, version
        )
        if not tx.one(
            "SELECT id FROM catalog WHERE tenant=? AND project=? AND name=?",
            (*scope(actor), service_name),
        ):
            fail(404, "Service not registered in scoped catalog")
        if record["payload"] != {"template": "python-api", "revision": 1}:
            fail(409, "Unsupported approved template revision")
        contents = python_api(service_name)
        service.audit(
            tx,
            actor,
            "scaffold.generated",
            {"service": service_name, "template_digest": record["digest"]},
        )
    return Response(
        contents,
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="' + service_name + '.zip"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/devops/profiles")
def devops_profiles(token: Token, service: Service):
    from . import devops_read
    from .governance import scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        return [
            {"name": name, "provider": profile["provider"]}
            for name, profile in devops_read.profiles(*scope(actor)).items()
        ]


@router.get("/devops/{profile}/{kind}")
def devops_discovery(
    profile: str, kind: str, token: Token, service: Service, run_id: int | None = None
):
    from . import devops_read
    from .governance import fail, scope

    if kind not in {"workflows", "runs", "artifacts"}:
        fail(422, "Unsupported read-only operation")
    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        selected = devops_read.profiles(*scope(actor)).get(profile)
        if not selected:
            fail(404, "Authorized DevOps profile not found")
        service.audit(
            tx, actor, "devops.read.requested", {"profile": profile, "kind": kind}
        )
    return devops_read.discover(selected, kind, run_id)


@router.get("/tls/profiles")
def tls_profiles(token: Token, service: Service):
    from . import network_security
    from .governance import scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        return [{"name": name} for name in network_security.profiles(*scope(actor))]


@router.get("/tls/{profile}")
def tls_probe(profile: str, token: Token, service: Service):
    from . import network_security
    from .governance import canon, fail, scope, sha

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        selected = network_security.profiles(*scope(actor)).get(profile)
        if not selected:
            fail(404, "Endpoint profile not found")
        service.audit(tx, actor, "network.tls.requested", {"profile": profile})
    result = {
        **network_security.probe(selected),
        "profile_digest": sha(canon(selected)),
    }
    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        if network_security.profiles(*scope(actor)).get(profile) != selected:
            fail(409, "Endpoint authorization changed during probe")
        observation = operations.record_probe(tx, actor, service.key, result)
        service.audit(
            tx,
            actor,
            "network.tls.observed",
            {
                "profile": profile,
                "observation": observation["name"],
                "digest": observation["digest"],
            },
        )
    return {**result, "observation": observation["name"]}


@router.get("/slo-report/{name}")
def slo_report(name: str, token: Token, service: Service):
    import time

    from .governance import fail

    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        row = operations.latest(tx, actor, "slo", name)
        if not row:
            fail(404, "SLO not found")
        return operations.slo_report(
            operations.checked(service.key, row),
            operations.rows(tx, actor, service.key, "observation"),
            time.time(),
        )


@router.get("/incident/{name}/context")
def incident_context(name: str, token: Token, service: Service):
    from .governance import fail

    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        row = operations.latest(tx, actor, "incident", name)
        if not row:
            fail(404, "Incident not found")
        return operations.incident_context(
            operations.checked(service.key, row),
            operations.rows(tx, actor, service.key, "observation"),
        )


@router.get("/dora-report")
def dora_report(start: int, end: int, token: Token, service: Service):
    from .governance import fail

    if not 0 <= start < end or end - start > 366 * 86400:
        fail(422, "DORA interval must be at most 366 days")
    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        rows = operations.rows(tx, actor, service.key, "deployment")
        report = operations.dora([row["payload"] for row in rows], start, end)
        return {
            **report,
            "source": "approved imported deployment receipts; not independently verified deployment telemetry",
            "source_digests": [
                row["payload"]["source_digest"]
                for row in rows
                if start <= row["payload"]["deployed"] < end
            ],
        }


@router.get("/compliance-evidence")
def compliance_evidence(token: Token, service: Service):
    """Export signed scoped record metadata, not a compliance certification."""
    import hashlib
    import hmac

    from .governance import canon, fail, now, scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        audit = tx.all(
            "SELECT * FROM audit WHERE tenant=? AND project=? ORDER BY seq LIMIT 10001",
            scope(actor),
        )
        if len(audit) > 10000:
            fail(409, "Audit export exceeds supported bound")
        previous = "0" * 64
        for seq, row in enumerate(audit, 1):
            signature = hmac.new(
                service.key,
                canon({k: v for k, v in row.items() if k != "signature"}).encode(),
                hashlib.sha256,
            ).hexdigest()
            if (
                row["seq"] != seq
                or row["previous"] != previous
                or not hmac.compare_digest(signature, row["signature"])
            ):
                fail(409, "Audit chain integrity failure")
            previous = row["signature"]
        records = []
        for kind in sorted(operations.KINDS):
            for row in operations.rows(tx, actor, service.key, kind, history=True):
                records.append(
                    {
                        k: row[k]
                        for k in (
                            "kind",
                            "name",
                            "version",
                            "digest",
                            "signature",
                            "created",
                        )
                    }
                )
        payload = {
            "tenant": actor["tenant"],
            "project": actor["project"],
            "generated": now(),
            "audit_events": len(audit),
            "audit_head": previous,
            "records": records,
            "scope": "integrity export; not a compliance certificate",
        }
        return {
            "payload": payload,
            "signature": hmac.new(
                service.key, canon(payload).encode(), hashlib.sha256
            ).hexdigest(),
        }


@router.get("/kubernetes/profiles")
def kubernetes_profiles(token: Token, service: Service):
    from . import kube_read
    from .governance import scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        return [
            {
                "name": name,
                "namespace": p["namespace"],
                "cluster_read": p["cluster_read"],
            }
            for name, p in kube_read.profiles(*scope(actor)).items()
        ]


@router.get("/kubernetes/{profile}/{kind}")
def kubernetes_discovery(profile: str, kind: str, token: Token, service: Service):
    from . import kube_read
    from .governance import fail, scope

    if kind not in kube_read.NAMESPACED.keys() | kube_read.CLUSTER.keys():
        fail(422, "Unsupported Kubernetes collection")
    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        selected = kube_read.profiles(*scope(actor)).get(profile)
        if not selected:
            fail(404, "Authorized Kubernetes profile not found")
        service.audit(
            tx, actor, "kubernetes.read.requested", {"profile": profile, "kind": kind}
        )
    return kube_read.discovery(selected, kind)


@router.get("/engineering-workspace/{environment}")
def engineering_workspace(environment: str, token: Token, service: Service):
    from . import engineering_workspace as engineering

    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        return engineering.workspace(tx, actor, service, environment)


@router.get("/environment-drift/{name}/{profile}")
def environment_drift(name: str, profile: str, token: Token, service: Service):
    from . import engineering_workspace as engineering
    from . import kube_read
    from .governance import fail, scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        row = operations.latest(tx, actor, "environment", name)
        if not row:
            fail(404, "Environment declaration not found")
        desired = operations.checked(service.key, row)
        selected = kube_read.profiles(*scope(actor)).get(profile)
        if not selected or selected["namespace"] != desired["payload"]["environment"]:
            fail(404, "Matching approved Kubernetes profile not found")
        service.audit(
            tx,
            actor,
            "environment.drift.requested",
            {"name": name, "profile": profile, "desired_digest": desired["digest"]},
        )
    observation = kube_read.discovery(selected, "deployments")
    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        current = operations.latest(tx, actor, "environment", name)
        if (
            not current
            or operations.checked(service.key, current)["digest"] != desired["digest"]
            or current["version"] != desired["version"]
            or kube_read.profiles(*scope(actor)).get(profile) != selected
        ):
            fail(409, "Environment revision or authorization changed during discovery")
        result = engineering.compare(desired, observation)
        service.audit(
            tx,
            actor,
            "environment.drift.observed",
            {
                "name": name,
                "profile": profile,
                "desired_digest": desired["digest"],
                "resource_version": result["resource_version"],
                "status": result["status"],
                "differences": result["differences"],
            },
        )
    return result


@router.get("/predictive/{profile}")
def predictive_report(profile: str, token: Token, service: Service):
    from . import network_security, predictive
    from .governance import canon, fail, scope, sha

    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        selected = network_security.profiles(*scope(actor)).get(profile)
        if not selected:
            fail(404, "Endpoint profile not found")
        digest = sha(canon(selected))
        records = operations.rows(tx, actor, service.key, "observation")
        return predictive.analyze(
            [r for r in records if r["payload"].get("profile_digest") == digest],
            profile,
        )


@router.get("/control-mappings")
def control_mappings(token: Token, service: Service):
    from . import compliance_mapping

    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        return compliance_mapping.report(tx, actor, service.key)


@router.get("/finding/{name}/history")
def finding_history(name: str, token: Token, service: Service):
    from . import finding_history as findings

    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        return findings.history(tx, actor, service.key, name)


@router.get("/workflow-runs")
def workflow_runs(token: Token, service: Service):
    from . import durable

    return durable.list_runs(service, token)


@router.post("/workflow-runs/{run_id}/{verb}")
def workflow_transition(run_id: str, verb: str, token: Token, service: Service):
    from . import durable

    return durable.advance(service, token, run_id, verb)


@router.get("/planning-reservations")
def reservations(token: Token, service: Service):
    from . import finance

    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        return [finance.public(row) for row in finance.records(tx, actor, service.key)]


@router.get("/cost-estimate")
def cost_estimate(quantity: int, unit_cents: int, token: Token, service: Service):
    from . import finance

    with service.db.transaction() as tx:
        service.auth(tx, token)
    return {
        "estimated_cents": finance.estimate(quantity, unit_cents),
        "source": "operator-declared unit rate; not a provider quote",
    }


@router.get("/service-graph")
def service_graph(token: Token, service: Service):
    from . import topology

    with service.db.transaction() as tx:
        actor = service.auth(tx, token)
        return topology.service_graph(
            operations.rows(tx, actor, service.key, "service")
        )


@router.get("/evidence-profiles")
def evidence_profiles(token: Token, service: Service):
    from . import evidence_sources
    from .governance import scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        return [
            {"name": name, "services": p["services"]}
            for name, p in evidence_sources.profiles(*scope(actor)).items()
        ]


@router.get("/evidence-report/{profile}")
def evidence_report(
    profile: str,
    token: Token,
    service: Service,
    source_service: str | None = None,
    code: str | None = None,
    trace_id: str | None = None,
):
    from . import evidence_sources
    from .governance import fail, scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        selected = evidence_sources.profiles(*scope(actor)).get(profile)
        if selected is None:
            fail(404, "Evidence profile not authorized")
        if source_service is not None and source_service not in selected["services"]:
            fail(403, "Service not authorized")
        if code is not None and not evidence_sources.CODE.fullmatch(code):
            fail(422, "Invalid error classification")
        if trace_id is not None and not evidence_sources.HEX.fullmatch(trace_id):
            fail(422, "Invalid trace ID")
        data = evidence_sources.report(
            evidence_sources.observations(selected), source_service, code, trace_id
        )
        service.audit(
            tx,
            actor,
            "evidence.read",
            {"profile": profile, "digest": data["source_sha256"]},
        )
        return data


@router.get("/repository-profiles")
def repository_profiles(token: Token, service: Service):
    from . import repository_scan
    from .governance import scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        return [{"name": name} for name in repository_scan.profiles(*scope(actor))]


@router.post("/repository-scan/{profile}")
def repository_secret_scan(profile: str, token: Token, service: Service):
    from . import repository_scan
    from .governance import fail, scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"}, True)
        selected = repository_scan.profiles(*scope(actor)).get(profile)
        if selected is None:
            fail(404, "Repository not authorized")
        result = repository_scan.scan(selected)
        service.audit(
            tx,
            actor,
            "repository.scan",
            {
                "profile": profile,
                "digest": result["source_sha256"],
                "findings": len(result["findings"]),
            },
        )
        return result


@router.get("/kube-metrics/{profile}")
def kubernetes_metrics(profile: str, token: Token, service: Service):
    from . import kube_read
    from .governance import fail, scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        selected = kube_read.profiles(*scope(actor)).get(profile)
        if not selected:
            fail(404, "Kubernetes profile not authorized")
        service.audit(tx, actor, "kubernetes.metrics.requested", {"profile": profile})
    return kube_read.node_metrics(selected)


@router.get("/kube-logs/{profile}/{pod}/{container}")
def kubernetes_logs(
    profile: str,
    pod: str,
    container: str,
    token: Token,
    service: Service,
    tail: int = 50,
):
    from . import kube_read
    from .governance import fail, scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"}, True)
        selected = kube_read.profiles(*scope(actor)).get(profile)
        if not selected:
            fail(404, "Kubernetes profile not authorized")
        service.audit(
            tx,
            actor,
            "kubernetes.logs.requested",
            {"profile": profile, "pod": pod, "container": container},
        )
    return kube_read.workload_logs(selected, pod, container, tail)


@router.get("/dev-leases")
def dev_lease_list(token: Token, service: Service):
    from . import dev_leases
    from .governance import scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        dev_leases.sweep(tx, actor, service.key)
        return [
            dev_leases.public(dev_leases.verify(service.key, row))
            for row in tx.all(
                "SELECT * FROM dev_leases WHERE tenant=? AND project=? ORDER BY created DESC,id LIMIT 200",
                scope(actor),
            )
        ]


@router.get("/dev-leases/{lease_id}/archive")
def dev_lease_archive(lease_id: str, token: Token, service: Service):
    from fastapi.responses import Response

    from . import dev_leases

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        row = dev_leases.get(tx, actor, service.key, lease_id)
        data = dev_leases.source_bytes(row)
        service.audit(
            tx,
            actor,
            "dev.archive.downloaded",
            {"id": lease_id, "digest": row["digest"]},
        )
    return Response(
        data,
        media_type="application/zip",
        headers={
            "Cache-Control": "no-store",
            "Content-Disposition": "attachment; filename=forge-workspace.zip",
        },
    )


@router.get("/local-artifacts")
def local_artifacts(token: Token, service: Service):
    from . import dev_leases
    from .governance import scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        return [
            dev_leases.public(dev_leases.verify(service.key, row))
            for row in tx.all(
                "SELECT * FROM local_artifacts WHERE tenant=? AND project=? ORDER BY created DESC,name LIMIT 200",
                scope(actor),
            )
        ]


@router.get("/local-artifacts/{name}/{version}/archive")
def local_artifact_archive(name: str, version: str, token: Token, service: Service):
    from fastapi.responses import Response

    from . import dev_leases

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        data = dev_leases.artifact_data(tx, actor, service.key, name, version)
        service.audit(
            tx, actor, "artifact.downloaded", {"name": name, "version": version}
        )
    return Response(
        data,
        media_type="application/zip",
        headers={
            "Cache-Control": "no-store",
            "Content-Disposition": "attachment; filename=forge-artifact.zip",
        },
    )


@router.get("/capacity-advice/{profile}")
def capacity_advice(profile: str, token: Token, service: Service):
    from . import capacity_advice, evidence_sources
    from .governance import fail, scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        selected = evidence_sources.profiles(*scope(actor)).get(profile)
        if not selected:
            fail(404, "Evidence profile not authorized")
    return capacity_advice.recommend(evidence_sources.observations(selected))


@router.get("/helm-repositories/{profile}")
def helm_repository(profile: str, token: Token, service: Service):
    from . import release_sources
    from .governance import fail, scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        selected = release_sources.helm_profiles(*scope(actor)).get(profile)
        if not selected:
            fail(404, "Helm repository outside authorized scope")
    return release_sources.helm_inventory(selected)


@router.get("/git-review/{profile}")
def git_review(profile: str, base: str, head: str, token: Token, service: Service):
    from . import release_sources, repository_scan
    from .governance import fail, scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        selected = repository_scan.profiles(*scope(actor)).get(profile)
        if not selected:
            fail(404, "Repository outside authorized scope")
    return release_sources.git_review(selected, base, head)


@router.post("/local-load/{profile}")
def local_load(profile: str, count: int, token: Token, service: Service):
    from . import local_load
    from .governance import fail, scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"}, True)
        selected = local_load.profiles(*scope(actor)).get(profile)
        if not selected:
            fail(404, "Load target outside authorized scope")
        service.audit(tx, actor, "load.requested", {"profile": profile, "count": count})
    return local_load.measure(selected, count)


@router.get("/argo/{profile}")
def argo_read(profile: str, token: Token, service: Service):
    from . import argo_read
    from .governance import fail, scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        selected = argo_read.profiles(*scope(actor)).get(profile)
        if not selected:
            fail(404, "Argo profile outside authorized scope")
    return argo_read.discover(selected)


@router.get("/network-inventory/{profile}")
def network_inventory(profile: str, token: Token, service: Service):
    from . import kube_read, network_inventory
    from .governance import fail, scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        selected = kube_read.profiles(*scope(actor)).get(profile)
        if not selected:
            fail(404, "Kubernetes profile outside authorized scope")
    return network_inventory.discover(selected)


@router.get("/secret-candidate/{name}")
def secret_candidate(name: str, token: Token, service: Service):
    from . import secret_rotation
    from .governance import identifier

    identifier(name)
    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"admin"}, True)
        record = secret_rotation.read(tx, actor, service.key, name)
        value = secret_rotation.candidate(service.key, actor, name)
        return {
            "name": name,
            "base_version": record["version"] if record else 0,
            "candidate_verifier": value,
        }


@router.post("/secret-check/{name}")
def secret_check(name: str, body: dict, token: Token, service: Service):
    from . import secret_rotation
    from .governance import exact, identifier

    identifier(name)
    exact(body, {"value"})
    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"admin"}, True)
        return secret_rotation.check(tx, actor, service.key, name, body["value"])


@router.get("/capacity-options/{profile}")
def capacity_options(
    profile: str, service_name: str, monthly_cents: int, token: Token, service: Service
):
    from . import capacity_advice, evidence_sources
    from .governance import fail, scope

    with service.db.transaction() as tx:
        actor = service.auth(tx, token, {"operator", "admin"})
        selected = evidence_sources.profiles(*scope(actor)).get(profile)
        if not selected or service_name not in selected["services"]:
            fail(404, "Evidence profile or service outside authorized scope")
    return capacity_advice.tradeoffs(
        evidence_sources.observations(selected), service_name, monthly_cents
    )
