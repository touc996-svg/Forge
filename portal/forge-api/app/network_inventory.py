"""Scoped discovery of actual Kubernetes ingress and network policy configurations."""

import re
from urllib.parse import quote

from .governance import fail
from .kube_read import fetch


def discover(profile):
    ns = profile["namespace"]
    root = "/apis/networking.k8s.io/v1/namespaces/" + quote(ns, safe="")
    report = {}
    for kind in ("ingresses", "networkpolicies"):
        data = fetch(profile, root + "/" + kind + "?limit=100")
        if (
            not isinstance(data, dict)
            or not isinstance(data.get("items"), list)
            or len(data["items"]) > 100
            or not isinstance(data.get("metadata"), dict)
        ):
            fail(502, "Invalid network collection")
        rows = []
        for item in data["items"]:
            if not isinstance(item, dict):
                fail(502, "Malformed network object")
            meta, spec = item.get("metadata", {}), item.get("spec", {})
            if (
                not isinstance(meta, dict)
                or not isinstance(spec, dict)
                or meta.get("namespace") != ns
            ):
                fail(502, "Network object outside namespace")
            name = meta.get("name")
            if not isinstance(name, str) or not re.fullmatch(
                r"[a-z0-9][a-z0-9.-]{0,252}", name
            ):
                fail(502, "Invalid network object identity")
            if kind == "networkpolicies":
                rows.append(
                    {
                        "name": name,
                        "policy_types": spec.get("policyTypes", []),
                        "ingress_rule_count": len(spec.get("ingress", [])),
                        "egress_rule_count": len(spec.get("egress", [])),
                    }
                )
                continue
            routes = []
            for rule in spec.get("rules", []):
                host = rule.get("host", "")
                if not isinstance(host, str) or not re.fullmatch(
                    r"[A-Za-z0-9.*-]{0,253}", host
                ):
                    fail(502, "Invalid hostname")
                for path in rule.get("http", {}).get("paths", []):
                    service = path.get("backend", {}).get("service", {})
                    backend = service.get("name")
                    port = service.get("port", {})
                    if isinstance(backend, str) and re.fullmatch(
                        r"[a-z0-9][a-z0-9-]{0,62}", backend
                    ):
                        routes.append(
                            {
                                "host": host,
                                "service": backend,
                                "port": port.get("number")
                                if type(port.get("number")) is int
                                else port.get("name"),
                                "path": path.get("path", "")[:256],
                            }
                        )
                    if len(routes) > 100:
                        fail(502, "Network route limit exceeded")
            rows.append(
                {
                    "name": name,
                    "routes": routes,
                    "tls_entry_count": len(spec.get("tls", [])),
                }
            )
        report[kind] = {"items": rows, "more": bool(data["metadata"].get("continue"))}
    return {
        "profile": profile["name"],
        "namespace": ns,
        "collections": report,
        "scope": "observed Kubernetes objects; not effective network path or certificate verification",
    }
