"""Approved replacement of a single pre-existing local test Ingress route."""

import http.client
import json
import os
import re
import ssl
from pathlib import Path
from urllib.parse import quote

from .governance import canon, fail, sha
from .infra_runner import InfraError
from .kube_read import NAMESPACE, fetch
from .release_sources import scoped


def profiles(tenant, project):
    return scoped(
        "FORGE_INGRESS_PROFILES",
        tenant,
        project,
        {
            "host",
            "port",
            "ca_file",
            "credential_env",
            "namespace",
            "ingress",
            "hostname",
            "backend",
            "backend_port",
            "zero_cost_verified",
            "disposable_local_cluster",
        },
    )


def validate(p):
    if (
        p["host"] != "127.0.0.1"
        or type(p["port"]) is not int
        or not 1 <= p["port"] <= 65535
        or p["zero_cost_verified"] is not True
        or p["disposable_local_cluster"] is not True
        or not isinstance(p["ca_file"], str)
        or not Path(p["ca_file"]).is_absolute()
        or not Path(p["ca_file"]).is_file()
        or Path(p["ca_file"]).is_symlink()
        or not isinstance(p["credential_env"], str)
        or not re.fullmatch(r"FORGE_KUBE_SECRET_[A-Z0-9_]{1,64}", p["credential_env"])
        or any(
            not isinstance(p[k], str) or not NAMESPACE.fullmatch(p[k])
            for k in ("namespace", "ingress", "backend")
        )
        or not isinstance(p["hostname"], str)
        or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,100}\.test", p["hostname"])
        or type(p["backend_port"]) is not int
        or not 1 <= p["backend_port"] <= 65535
    ):
        fail(403, "Dedicated local test Ingress profile required")


def route(p):
    return {
        "host": p["hostname"],
        "http": {
            "paths": [
                {
                    "path": "/",
                    "pathType": "Prefix",
                    "backend": {
                        "service": {
                            "name": p["backend"],
                            "port": {"number": p["backend_port"]},
                        }
                    },
                }
            ]
        },
    }


def observe(p):
    validate(p)
    ns = quote(p["namespace"], safe="")
    path = f"/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses/{quote(p['ingress'], safe='')}"
    obj = fetch(p, path)
    svc = fetch(p, f"/api/v1/namespaces/{ns}/services/{quote(p['backend'], safe='')}")
    if not isinstance(obj, dict) or not isinstance(svc, dict):
        raise InfraError("Invalid Kubernetes response")
    meta, spec = obj.get("metadata", {}), obj.get("spec", {})
    sm, ss = svc.get("metadata", {}), svc.get("spec", {})
    if not all(isinstance(x, dict) for x in (meta, spec, sm, ss)):
        raise InfraError("Invalid Kubernetes object")
    labels = meta.get("labels", {})
    if (
        meta.get("namespace") != p["namespace"]
        or meta.get("name") != p["ingress"]
        or labels.get("forge.tenant") != p["tenant"]
        or labels.get("forge.project") != p["project"]
        or meta.get("annotations")
        or not isinstance(meta.get("uid"), str)
        or not isinstance(meta.get("resourceVersion"), str)
        or set(spec) - {"ingressClassName", "rules"}
        or not isinstance(spec.get("rules"), list)
        or len(spec["rules"]) != 1
        or spec["rules"][0].get("host") != p["hostname"]
        or len(spec["rules"][0].get("http", {}).get("paths", [])) != 1
        or sm.get("namespace") != p["namespace"]
        or sm.get("name") != p["backend"]
        or not isinstance(sm.get("uid"), str)
        or not isinstance(sm.get("resourceVersion"), str)
        or sm.get("labels", {}).get("forge.tenant") != p["tenant"]
        or sm.get("labels", {}).get("forge.project") != p["project"]
        or ss.get("type") != "ClusterIP"
        or ss.get("externalIPs")
        or not any(x.get("port") == p["backend_port"] for x in ss.get("ports", []))
    ):
        raise InfraError("Ingress or backend outside restricted local scope")
    # Existing rule content sealed into review; no TLS, default backend, custom annotations or unrelated rules.
    result = {
        "profile": p["name"],
        "profile_digest": sha(canon(p)),
        "resource_version": meta["resourceVersion"],
        "uid": meta["uid"],
        "before_digest": sha(canon(spec)),
        "service_uid": sm["uid"],
        "service_version": sm["resourceVersion"],
        "desired_rule": route(p),
    }
    return path, obj, result


def review(p):
    return observe(p)[2]


def put(p, path, obj):
    token = os.getenv(p["credential_env"])
    if not token or len(token) > 8192 or "\n" in token or "\r" in token:
        raise InfraError("Ingress credential unavailable")
    try:
        context = ssl.create_default_context(cafile=p["ca_file"])
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        conn = http.client.HTTPSConnection(
            p["host"], p["port"], context=context, timeout=5
        )
        try:
            conn.request(
                "PUT",
                path,
                body=canon(obj).encode(),
                headers={
                    "Authorization": "Bearer " + token,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            response = conn.getresponse()
            if response.status != 200:
                raise InfraError("Ingress update rejected or conflict")
            body = response.read(1048577)
            if len(body) > 1048576:
                raise InfraError("Ingress update result exceeds limit")
            return json.loads(body)
        finally:
            conn.close()
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise InfraError(
            "Ingress update outcome uncertain; inspect before retry"
        ) from exc


def apply(p, reviewed, poll):
    path, obj, before = observe(p)
    if before != reviewed:
        raise InfraError("Ingress or backend changed after review")
    if poll():
        raise InfraError("Authorization withdrawn before ingress update")
    # Preserve ownership and immutable resourceVersion for optimistic concurrency.
    metadata = {
        k: obj["metadata"][k]
        for k in ("name", "namespace", "uid", "resourceVersion", "labels")
    }
    desired = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "Ingress",
        "metadata": metadata,
        "spec": {**obj["spec"], "rules": [route(p)]},
    }
    put(p, path, desired)
    _, after, observed = observe(p)
    if (
        observed["uid"] != reviewed["uid"]
        or observed["service_uid"] != reviewed["service_uid"]
        or observed["service_version"] != reviewed["service_version"]
        or after["spec"] != desired["spec"]
    ):
        raise InfraError(
            "Ingress post-update configuration differs; manual review required"
        )
    return {
        "profile": p["name"],
        "before_digest": reviewed["before_digest"],
        "after_digest": observed["before_digest"],
        "route": route(p),
        "verified_config": True,
        "traffic_or_tls_verified": False,
        "scope": "Kubernetes object replacement only; no effective traffic or TLS claim",
    }
