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


def fetch(profile, path, *, text=False):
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
                    "Accept": "text/plain" if text else "application/json",
                    "User-Agent": "FORGE-read-only",
                },
            )
            response = connection.getresponse()
            if response.status != 200:
                fail(502, "Kubernetes denied discovery or returned an error")
            limit = 65536 if text else 4 * 1024 * 1024
            body = response.read(limit + 1)
            if len(body) > limit:
                fail(502, "Kubernetes response too large")
            return body.decode("utf-8", errors="replace") if text else json.loads(body)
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


def node_metrics(profile):
    if not profile["cluster_read"]:
        fail(403, "Cluster metrics not authorized")
    data = fetch(profile, "/apis/metrics.k8s.io/v1beta1/nodes?limit=100")
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("items"), list)
        or len(data["items"]) > 100
    ):
        fail(502, "Malformed or oversized node metrics")
    rows = []
    for item in data["items"]:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("metadata"), dict)
            or not isinstance(item.get("usage"), dict)
        ):
            fail(502, "Malformed node metric")
        # Preserve Kubernetes quantity units; do not fabricate percent without capacity.
        name = item["metadata"].get("name")
        cpu, memory = item["usage"].get("cpu"), item["usage"].get("memory")
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", name)
            or not isinstance(cpu, str)
            or not re.fullmatch(r"[0-9]{1,18}(?:n|u|m)?", cpu)
            or not isinstance(memory, str)
            or not re.fullmatch(r"[0-9]{1,18}(?:Ki|Mi|Gi|Ti)?", memory)
        ):
            fail(502, "Unsupported Kubernetes metric quantity")
        timestamp, window = item.get("timestamp"), item.get("window")
        if (
            not isinstance(timestamp, str)
            or not re.fullmatch(r"[0-9TZ:.-]{10,40}", timestamp)
            or not isinstance(window, str)
            or not re.fullmatch(r"[0-9.]{1,16}s", window)
        ):
            fail(502, "Invalid metrics timestamp/window")
        rows.append(
            {
                "name": name,
                "cpu_quantity": cpu,
                "memory_quantity": memory,
                "timestamp": timestamp,
                "window": window,
            }
        )
    return {
        "profile": profile["name"],
        "observed_at": now(),
        "items": rows,
        "scope": "Metrics API quantities; no utilization percent without node capacity",
    }


def workload_logs(profile, pod, container, tail):
    if (
        not isinstance(pod, str)
        or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", pod)
        or not isinstance(container, str)
        or not NAMESPACE.fullmatch(container)
        or type(tail) is not int
        or not 1 <= tail <= 200
    ):
        fail(422, "Invalid bounded pod log request")
    namespace = quote(profile["namespace"], safe="")
    resource = fetch(
        profile, f"/api/v1/namespaces/{namespace}/pods/{quote(pod, safe='')}"
    )
    meta = resource.get("metadata", {})
    if (
        meta.get("namespace") != profile["namespace"]
        or meta.get("name") != pod
        or container
        not in [c.get("name") for c in resource.get("spec", {}).get("containers", [])]
    ):
        fail(403, "Workload identity outside profile")
    data = fetch(
        profile,
        f"/api/v1/namespaces/{namespace}/pods/{quote(pod, safe='')}/log?container={quote(container, safe='')}&tailLines={tail}&limitBytes=65536&timestamps=true",
        text=True,
    )
    # Do not return arbitrary application messages that could contain credentials.
    rows = []
    for line in data.splitlines()[-tail:]:
        parts = line.split(" ", 1)
        if len(parts) != 2:
            continue
        stamp, message = parts
        if not re.fullmatch(r"[0-9TZ:.-]{10,40}", stamp):
            continue
        level = "unknown"
        for candidate in ("critical", "error", "warning", "info", "debug"):
            if re.search(r"\b" + candidate + r"\b", message, re.IGNORECASE):
                level = candidate
                break
        rows.append({"timestamp": stamp, "level": level})
    return {
        "profile": profile["name"],
        "namespace": profile["namespace"],
        "pod": pod,
        "container": container,
        "lines": rows,
        "scope": "actual bounded Kubernetes log retrieval with message bodies omitted",
    }
