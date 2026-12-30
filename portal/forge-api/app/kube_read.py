"""Server-approved Kubernetes read-only discovery over verified TLS."""

import http.client
import json
import os
import re
import ssl
from pathlib import Path
from urllib.parse import quote

from .governance import exact, fail, identifier, now

NAMESPACE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
NAMESPACED = {
    "pods": "/api/v1/namespaces/{ns}/pods",
    "deployments": "/apis/apps/v1/namespaces/{ns}/deployments",
    "services": "/api/v1/namespaces/{ns}/services",
    "events": "/api/v1/namespaces/{ns}/events",
}
CLUSTER = {"nodes": "/api/v1/nodes", "namespaces": "/api/v1/namespaces"}


def profiles(tenant, project):
    config = os.getenv("FORGE_KUBE_PROFILES")
    if not config:
        return {}
    file = Path(config)
    if (
        not file.is_file()
        or file.is_symlink()
        or file.stat().st_mode & 0o077
        or file.stat().st_size > 65536
    ):
        fail(503, "Kubernetes profile file must be private and bounded")
    try:
        entries = json.loads(file.read_text())
    except (OSError, ValueError):
        fail(503, "Kubernetes profiles unavailable")
    if not isinstance(entries, list) or len(entries) > 100:
        fail(503, "Invalid Kubernetes profile format")
    result = {}
    for p in entries:
        if not isinstance(p, dict) or (p.get("tenant"), p.get("project")) != (
            tenant,
            project,
        ):
            continue
        exact(
            p,
            {
                "tenant",
                "project",
                "name",
                "host",
                "port",
                "ca_file",
                "namespace",
                "credential_env",
                "cluster_read",
                "zero_cost_verified",
            },
        )
        identifier(p["name"])
        if (
            not isinstance(p["host"], str)
            or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", p["host"])
            or type(p["port"]) is not int
            or not 1 <= p["port"] <= 65535
        ):
            fail(503, "Invalid Kubernetes API endpoint")
        if not isinstance(p["namespace"], str) or not NAMESPACE.fullmatch(
            p["namespace"]
        ):
            fail(503, "Invalid Kubernetes namespace")
        if not isinstance(p["credential_env"], str) or not re.fullmatch(
            r"FORGE_KUBE_SECRET_[A-Z0-9_]{1,64}", p["credential_env"]
        ):
            fail(503, "Invalid Kubernetes credential reference")
        ca = p["ca_file"]
        if (
            not isinstance(ca, str)
            or not Path(ca).is_absolute()
            or not Path(ca).is_file()
            or Path(ca).is_symlink()
        ):
            fail(503, "A trusted Kubernetes CA file is required")
        if (
            type(p["cluster_read"]) is not bool
            or p["zero_cost_verified"] is not True
            or p["name"] in result
        ):
            fail(503, "Invalid Kubernetes authorization profile")
        result[p["name"]] = p
    return result


def fetch(profile, path):
    token = os.getenv(profile["credential_env"])
    if not token or len(token) > 8192 or "\n" in token or "\r" in token:
        fail(503, "Kubernetes credential unavailable")
    try:
        context = ssl.create_default_context(cafile=profile["ca_file"])
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        connection = http.client.HTTPSConnection(
            profile["host"], profile["port"], context=context, timeout=5
        )
        try:
            connection.request(
                "GET",
                path,
                headers={
                    "Authorization": "Bearer " + token,
                    "Accept": "application/json",
                    "User-Agent": "FORGE-read-only",
                },
            )
            response = connection.getresponse()
            if response.status != 200:
                fail(502, "Kubernetes denied discovery or returned an error")
            body = response.read(4 * 1024 * 1024 + 1)
            if len(body) > 4 * 1024 * 1024:
                fail(502, "Kubernetes response too large")
            return json.loads(body)
        finally:
            connection.close()
    except (OSError, ValueError, http.client.HTTPException):
        fail(502, "Kubernetes API unavailable")


def discovery(profile, kind):
    namespace = profile["namespace"]
    if kind in NAMESPACED:
        path = NAMESPACED[kind].format(ns=quote(namespace, safe=""))
    elif kind in CLUSTER and profile["cluster_read"]:
        path = CLUSTER[kind]
    else:
        fail(403, "Kubernetes collection not authorized")
    data = fetch(profile, path + "?limit=100")
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("items"), list)
        or not isinstance(data.get("metadata"), dict)
    ):
        fail(502, "Malformed Kubernetes response")
    rows = []
    for obj in data["items"][:100]:
        if not isinstance(obj, dict) or not isinstance(obj.get("metadata"), dict):
            fail(502, "Malformed Kubernetes resource")
        meta = obj["metadata"]
        if kind in NAMESPACED and meta.get("namespace") != namespace:
            fail(502, "Kubernetes returned resource outside requested namespace")
        row = {
            "name": meta.get("name"),
            "namespace": meta.get("namespace"),
            "uid": meta.get("uid"),
            "observed_resource_version": meta.get("resourceVersion"),
        }
        status = obj.get("status", {})
        if kind == "deployments":
            row.update(
                {
                    k: status.get(k, 0)
                    for k in (
                        "replicas",
                        "readyReplicas",
                        "availableReplicas",
                        "unavailableReplicas",
                    )
                }
            )
            row["desired_replicas"] = obj.get("spec", {}).get("replicas")
            row["images"] = [
                c.get("image")
                for c in obj.get("spec", {})
                .get("template", {})
                .get("spec", {})
                .get("containers", [])
            ]
        elif kind in {"pods", "namespaces"}:
            row["phase"] = status.get("phase")
        elif kind == "nodes":
            row["conditions"] = [
                {"type": c.get("type"), "status": c.get("status")}
                for c in status.get("conditions", [])
            ]
        elif kind == "events":
            row.update(
                {
                    "reason": obj.get("reason"),
                    "type": obj.get("type"),
                    "count": obj.get("count"),
                }
            )
        elif kind == "services":
            row["type"] = obj.get("spec", {}).get("type")
        rows.append(row)
    return {
        "profile": profile["name"],
        "namespace": namespace,
        "kind": kind,
        "observed_at": now(),
        "resource_version": data["metadata"].get("resourceVersion"),
        "more": bool(data["metadata"].get("continue")),
        "items": rows,
    }
